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

#include "dcpp/ClientManager.h"
#include "dcpp/ConnectionManager.h"
#include "dcpp/ConnectivityManager.h"
#include "dcpp/Exception.h"
#include "dcpp/LogManager.h"
#include "dcpp/SearchManager.h"
#include "dcpp/SettingsManager.h"
#include "dcpp/Util.h"

#include <QFileInfo>
#include <QHostAddress>
#include <QtGlobal>
#if QT_VERSION >= 0x050000
#include <QStandardPaths>
#endif

using namespace dcpp;

namespace {
// How long one piactl call may take before it is abandoned.
const int PIACTL_TIMEOUT_MS = 15000;
// How long PIA may be without a forwarded port before switching to passive
// mode. Short gaps happen on every reconnect and are ignored.
const qint64 PASSIVE_GRACE_MS = 60000;
const int DEFAULT_POLL_SECONDS = 10;
}

PiaPortSync::PiaPortSync() :
    proc(new QProcess(this)),
    current(Query::None),
    enabled(false),
    passiveFallback(true),
    portQueryOk(false),
    wentPassive(false)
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
    current = Query::None;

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
    passiveFallback = WBGET(WB_PIA_SYNC_PASSIVE_FALLBACK, true);

    const QString configured = WSGET(WS_PIA_SYNC_PIACTL_PATH).trimmed();
    piactl = configured.isEmpty() ? findPiaCtl() : configured;

    const int seconds = qBound(3, WIGET(WI_PIA_SYNC_POLL_SECONDS, DEFAULT_POLL_SECONDS), 3600);

    if (!enabled) {
        if (pollTimer.isActive())
            log(tr("stopped."));

        pollTimer.stop();
        timeoutTimer.stop();
        current = Query::None;
        if (proc->state() != QProcess::NotRunning)
            proc->kill();

        noPortSince.invalidate();
        wentPassive = false;
        return;
    }

    if (piactl.isEmpty() || !QFileInfo(piactl).isFile()) {
        pollTimer.stop();
        logOnce(tr("piactl was not found. Install PIA, or set the location of piactl "
                   "in Preferences > Connection."));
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
    if (!enabled || current != Query::None || proc->state() != QProcess::NotRunning)
        return;

    rawPort.clear();
    rawVpnIp.clear();
    portQueryOk = false;

    startQuery(Query::Port);
}

void PiaPortSync::startQuery(Query q) {
    current = q;

    QStringList args;
    args << "get" << (q == Query::Port ? "portforward" : "vpnip");

    proc->start(piactl, args);
    timeoutTimer.start(PIACTL_TIMEOUT_MS);
}

void PiaPortSync::slotProcessFinished(int exitCode, QProcess::ExitStatus status) {
    timeoutTimer.stop();

    if (current == Query::None) {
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
    if (error != QProcess::FailedToStart || current == Query::None)
        return;

    timeoutTimer.stop();
    finishQuery(false, QString());
}

void PiaPortSync::slotProcessTimeout() {
    logOnce(tr("piactl did not answer within %1 seconds.").arg(PIACTL_TIMEOUT_MS / 1000));
    proc->kill(); // finished() follows and ends this poll round
}

void PiaPortSync::finishQuery(bool ok, const QString &value) {
    if (current == Query::Port) {
        portQueryOk = ok;
        rawPort = value;

        if (!ok) {
            current = Query::None;
            handleNoPort(tr("could not ask PIA for the forwarded port. Check that PIA is running "
                            "(or that \"piactl background enable\" has been run)."));
            return;
        }

        startQuery(Query::VpnIp);
        return;
    }

    if (current == Query::VpnIp) {
        rawVpnIp = ok ? value : QString();
        current = Query::None;
        evaluate();
    }
}

void PiaPortSync::evaluate() {
    bool isNumber = false;
    const int port = rawPort.toInt(&isNumber);
    const bool havePort = isNumber && port >= 1 && port <= 65535;

    QString vpnIp;
    QHostAddress addr;
    if (addr.setAddress(rawVpnIp) && addr.protocol() == QAbstractSocket::IPv4Protocol)
        vpnIp = rawVpnIp;

    if (!havePort) {
        // PIA reports Inactive, Attempting, Failed or Unavailable.
        handleNoPort(tr("PIA has no forwarded port right now (PIA says \"%1\"). Waiting.")
                     .arg(rawPort.isEmpty() ? tr("nothing") : rawPort));
        return;
    }

    noPortSince.invalidate();
    applyPort(port, vpnIp);
}

void PiaPortSync::handleNoPort(const QString &why) {
    if (!noPortSince.isValid())
        noPortSince.start();

    logOnce(why);

    if (passiveFallback && !wentPassive && noPortSince.elapsed() >= PASSIVE_GRACE_MS)
        goPassive();
}

void PiaPortSync::applyPort(int port, const QString &vpnIp) {
    SettingsManager *SM = SettingsManager::getInstance();
    const string portStr = Util::toString(port);

    const bool portsChanged =
            SETTING(TCP_PORT) != port ||
            SETTING(UDP_PORT) != port ||
            ConnectionManager::getInstance()->getPort() != portStr ||
            SearchManager::getInstance()->getPort() != portStr;
    const bool modeChanged =
            SETTING(INCOMING_CONNECTIONS) != SettingsManager::INCOMING_DIRECT ||
            BOOLSETTING(AUTO_DETECT_CONNECTION);
    const bool ipChanged = !vpnIp.isEmpty() && SETTING(EXTERNAL_IP) != _tq(vpnIp);

    const QString activeMsg = tr("forwarded port %1 is active%2.")
            .arg(port)
            .arg(vpnIp.isEmpty() ? QString() : tr(" (external IP %1)").arg(vpnIp));

    if (!portsChanged && !modeChanged && !ipChanged) {
        logOnce(activeMsg);
        return;
    }

    // PIA forwards one port for TCP and UDP. Active mode with fixed ports is
    // the only mode that fits; UPnP and auto-detect would fight this.
    SM->set(SettingsManager::AUTO_DETECT_CONNECTION, false);
    SM->set(SettingsManager::INCOMING_CONNECTIONS, SettingsManager::INCOMING_DIRECT);
    SM->set(SettingsManager::TCP_PORT, port);
    SM->set(SettingsManager::UDP_PORT, port);

    // The encrypted (TLS) port can't share the TCP port, and PIA forwards
    // only one, so TLS stays unreachable from outside either way. Just keep
    // it from colliding. The DHT port is UDP, so it can't share it either.
    const int spare = port < 65535 ? port + 1 : port - 1;
    if (SETTING(TLS_PORT) == port)
        SM->set(SettingsManager::TLS_PORT, spare);
    if (SETTING(DHT_PORT) == port)
        SM->set(SettingsManager::DHT_PORT, spare);

    if (!vpnIp.isEmpty())
        SM->set(SettingsManager::EXTERNAL_IP, _tq(vpnIp));

    SM->save();

    restartSockets();
    wentPassive = false;

    const bool tcpOk = ConnectionManager::getInstance()->getPort() == portStr;
    const bool udpOk = SearchManager::getInstance()->getPort() == portStr;

    if (tcpOk && udpOk) {
        log(tr("applied forwarded port %1 (TCP and UDP)%2; hubs updated.")
            .arg(port)
            .arg(vpnIp.isEmpty() ? QString() : tr(", external IP %1").arg(vpnIp)));
        lastLogged = activeMsg; // don't repeat "is active" on the next poll
    } else {
        log(tr("set port %1, but the client is not listening on it (TCP %2, UDP %3). "
               "Will retry.")
            .arg(port)
            .arg(tcpOk ? tr("ok") : tr("failed"))
            .arg(udpOk ? tr("ok") : tr("failed")));
    }
}

void PiaPortSync::goPassive() {
    wentPassive = true;

    if (SETTING(INCOMING_CONNECTIONS) == SettingsManager::INCOMING_FIREWALL_PASSIVE)
        return;

    SettingsManager *SM = SettingsManager::getInstance();
    SM->set(SettingsManager::INCOMING_CONNECTIONS, SettingsManager::INCOMING_FIREWALL_PASSIVE);
    SM->save();

    ClientManager::getInstance()->infoUpdated();

    log(tr("PIA has had no forwarded port for %1 seconds; switched to passive mode "
           "until it returns.").arg(PASSIVE_GRACE_MS / 1000));
}

void PiaPortSync::restartSockets() {
    // Same steps as MainWindow::startSocket(true), but errors go to the log
    // instead of a message box, since nobody may be at the computer.
    ConnectivityManager::getInstance()->updateLast();
    try {
        ConnectivityManager::getInstance()->setup(true);
    } catch (const Exception &e) {
        log(tr("could not open the %1 port.").arg(_q(e.getError())));
    }
    ClientManager::getInstance()->infoUpdated();
}

void PiaPortSync::log(const QString &msg) {
    lastLogged = msg;
    LogManager::getInstance()->message(_tq(tr("PIA port sync: ") + msg));
}

void PiaPortSync::logOnce(const QString &msg) {
    if (msg != lastLogged)
        log(msg);
}
