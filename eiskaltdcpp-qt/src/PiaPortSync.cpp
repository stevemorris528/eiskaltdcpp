/***************************************************************************
*                                                                         *
*   This program is free software; you can redistribute it and/or modify  *
*   it under the terms of the GNU General Public License as published by  *
*   the Free Software Foundation; either version 3 of the License, or     *
*   (at your option) any later version.                                   *
*                                                                         *
***************************************************************************/

#include "PiaPortSync.h"
#include "WulforSettings.h"
#include "WulforUtil.h"

#include "dcpp/LogManager.h"
#include "dcpp/SettingsManager.h"
#include "dcpp/Util.h"

#include <QFileInfo>
#include <QStringList>
#include <QtGlobal>
#if QT_VERSION >= 0x050000
#include <QStandardPaths>
#endif

using namespace dcpp;

namespace {
// How long one piactl call may take before it is abandoned.
const int PIACTL_TIMEOUT_MS = 15000;
const int DEFAULT_POLL_SECONDS = 10;
}

PiaPortSync::PiaPortSync() :
    proc(new QProcess(this)),
    querying(false),
    enabled(false)
{
    connect(&pollTimer, SIGNAL(timeout()), this, SLOT(poll()));

    timeoutTimer.setSingleShot(true);
    connect(&timeoutTimer, SIGNAL(timeout()), this, SLOT(slotProcessTimeout()));

    connect(proc, SIGNAL(finished(int,QProcess::ExitStatus)),
            this, SLOT(slotProcessFinished(int,QProcess::ExitStatus)));
#if QT_VERSION >= 0x050600
    connect(proc, SIGNAL(errorOccurred(QProcess::ProcessError)),
            this, SLOT(slotProcessError(QProcess::ProcessError)));
#else
    connect(proc, SIGNAL(error(QProcess::ProcessError)),
            this, SLOT(slotProcessError(QProcess::ProcessError)));
#endif
}

PiaPortSync::~PiaPortSync() {
    pollTimer.stop();
    timeoutTimer.stop();
    querying = false;

    if (proc->state() != QProcess::NotRunning) {
        proc->disconnect(this);
        proc->kill();
        proc->waitForFinished(2000);
    }
}

QString PiaPortSync::findPiaCtl() {
    QStringList candidates;

#if defined(Q_OS_WIN)
    const char *envs[] = { "ProgramW6432", "ProgramFiles", "ProgramFiles(x86)" };
    for (const char *env : envs) {
        const QString base = QString::fromLocal8Bit(qgetenv(env));
        if (!base.isEmpty())
            candidates << base + "/Private Internet Access/piactl.exe";
    }
#elif defined(Q_OS_MAC)
    candidates << "/Applications/Private Internet Access.app/Contents/MacOS/piactl";
#else
    candidates << "/opt/piavpn/bin/piactl" << "/usr/local/bin/piactl" << "/usr/bin/piactl";
#endif

    for (const QString &path : candidates) {
        if (QFileInfo(path).isFile())
            return path;
    }

#if QT_VERSION >= 0x050000
    return QStandardPaths::findExecutable("piactl");
#else
    return QString();
#endif
}

void PiaPortSync::reload() {
    enabled = WBGET(WB_PIA_SYNC_ENABLED, false);

    const QString configured = WSGET(WS_PIA_SYNC_PIACTL_PATH).trimmed();
    piactl = configured.isEmpty() ? findPiaCtl() : configured;

    const int seconds = qBound(3, WIGET(WI_PIA_SYNC_POLL_SECONDS, DEFAULT_POLL_SECONDS), 3600);

    if (!enabled) {
        if (pollTimer.isActive())
            log(tr("stopped."));

        pollTimer.stop();
        timeoutTimer.stop();
        querying = false;
        if (proc->state() != QProcess::NotRunning)
            proc->kill();
        return;
    }

    if (piactl.isEmpty() || !QFileInfo(piactl).isFile()) {
        pollTimer.stop();
        logOnce(tr("piactl was not found. Install PIA, or set the location of piactl "
                   "in Preferences > Connection > PIA VPN."));
        return;
    }

    if (!pollTimer.isActive() || pollTimer.interval() != seconds * 1000)
        log(tr("checking PIA every %1 seconds using %2").arg(seconds).arg(piactl));

    pollTimer.start(seconds * 1000);
    recheck();
}

void PiaPortSync::recheck() {
    if (enabled)
        QTimer::singleShot(0, this, SLOT(poll()));
}

void PiaPortSync::poll() {
    if (!enabled || querying || proc->state() != QProcess::NotRunning)
        return;

    querying = true;
    proc->start(piactl, QStringList() << "get" << "portforward");
    timeoutTimer.start(PIACTL_TIMEOUT_MS);
}

void PiaPortSync::slotProcessFinished(int exitCode, QProcess::ExitStatus status) {
    timeoutTimer.stop();

    if (!querying) {
        proc->readAll(); // a call we abandoned; discard it
        return;
    }

    // piactl prints the value on its last line.
    QString value;
    const QStringList lines = QString::fromLocal8Bit(proc->readAllStandardOutput())
            .split('\n', QString::SkipEmptyParts);
    if (!lines.isEmpty())
        value = lines.last().trimmed();

    finishQuery(status == QProcess::NormalExit && exitCode == 0, value);
}

void PiaPortSync::slotProcessError(QProcess::ProcessError error) {
    // Every other error is followed by finished(); only a failed start isn't.
    if (error != QProcess::FailedToStart || !querying)
        return;

    timeoutTimer.stop();
    finishQuery(false, QString());
}

void PiaPortSync::slotProcessTimeout() {
    logOnce(tr("piactl did not answer within %1 seconds.").arg(PIACTL_TIMEOUT_MS / 1000));
    proc->kill(); // finished() follows and ends this check
}

void PiaPortSync::finishQuery(bool ok, const QString &value) {
    querying = false;

    if (!ok) {
        logOnce(tr("could not ask PIA for the forwarded port. Check that PIA is running "
                   "(or that \"piactl background enable\" has been run)."));
        return;
    }

    bool isNumber = false;
    const int port = value.toInt(&isNumber);
    if (!isNumber || port < 1 || port > 65535) {
        // PIA reports Inactive, Attempting, Failed or Unavailable. Leave the
        // current port alone until PIA has one again.
        logOnce(tr("PIA has no forwarded port right now (PIA says \"%1\"). Waiting.")
                .arg(value.isEmpty() ? tr("nothing") : value));
        return;
    }

    applyPort(port);
}

void PiaPortSync::applyPort(int port) {
    // Only the TCP, UDP and TLS port settings are written. Nothing else in
    // the client is touched. TLS is the PIA port + 1, the same as the
    // client's own Preferences OK button does when TLS equals TCP.
    const int tls = port + 1;
    if (SETTING(TCP_PORT) == port && SETTING(UDP_PORT) == port && SETTING(TLS_PORT) == tls)
        return;

    SettingsManager *SM = SettingsManager::getInstance();
    SM->set(SettingsManager::TCP_PORT, port);
    SM->set(SettingsManager::UDP_PORT, port);
    SM->set(SettingsManager::TLS_PORT, tls);
    SM->save();

    log(tr("TCP and UDP port set to PIA's forwarded port %1, TLS port to %2, and saved.")
        .arg(port).arg(tls));
}

void PiaPortSync::log(const QString &msg) {
    lastLogged = msg;
    LogManager::getInstance()->message(_tq(tr("PIA port sync: ") + msg));
}

void PiaPortSync::logOnce(const QString &msg) {
    if (msg != lastLogged)
        log(msg);
}
