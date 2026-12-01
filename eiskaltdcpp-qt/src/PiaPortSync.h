/***************************************************************************
*                                                                         *
*   This program is free software; you can redistribute it and/or modify  *
*   it under the terms of the GNU General Public License as published by  *
*   the Free Software Foundation; either version 3 of the License, or     *
*   (at your option) any later version.                                   *
*                                                                         *
***************************************************************************/

#pragma once

// PIA VPN port forwarding sync.
//
// Private Internet Access assigns one forwarded port (TCP and UDP) that can
// change every time the VPN reconnects. This class asks PIA's command-line
// tool (piactl) for that port and the VPN's public IP, and applies them to the
// client's own connection settings, then re-opens the listening sockets and
// tells every connected hub - the same thing the Preferences OK button does,
// without touching the user interface.

#include "dcpp/stdinc.h"
#include "dcpp/Singleton.h"

#include <QObject>
#include <QProcess>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QElapsedTimer>

// Keys in the Qt client's own settings (WulforSettings).
#define WB_PIA_SYNC_ENABLED         "pia-sync/enabled"
#define WB_PIA_SYNC_PASSIVE_FALLBACK "pia-sync/passive-fallback"
#define WS_PIA_SYNC_PIACTL_PATH     "pia-sync/piactl-path"
#define WI_PIA_SYNC_POLL_SECONDS    "pia-sync/poll-seconds"

class PiaPortSync : public QObject, public dcpp::Singleton<PiaPortSync>
{
    Q_OBJECT
    friend class dcpp::Singleton<PiaPortSync>;

public:
    // Re-read the user's settings and start or stop syncing accordingly.
    void reload();
    // Ask PIA again right away instead of waiting for the next poll.
    void recheck();

    // Search the usual install locations for piactl. Empty if not found.
    static QString findPiaCtl();

private Q_SLOTS:
    void poll();
    void slotProcessFinished(int exitCode, QProcess::ExitStatus status);
    void slotProcessError(QProcess::ProcessError error);
    void slotProcessTimeout();

private:
    PiaPortSync();
    ~PiaPortSync() override;

    enum class Query { None, Port, VpnIp };

    void startQuery(Query q);
    void finishQuery(bool ok, const QString &value);
    void evaluate();
    void handleNoPort(const QString &why);
    void applyPort(int port, const QString &vpnIp);
    void goPassive();
    void restartSockets();
    void log(const QString &msg);
    void logOnce(const QString &msg);

    QTimer pollTimer;
    QTimer timeoutTimer;
    QProcess *proc;
    Query current;

    QString piactl;
    bool enabled;
    bool passiveFallback;

    // Results of the current poll round.
    QString rawPort;
    QString rawVpnIp;
    bool portQueryOk;

    // Remember the last message so the log isn't flooded every poll.
    QString lastLogged;
    // How long PIA has been without a forwarded port.
    QElapsedTimer noPortSince;
    bool wentPassive;
};
