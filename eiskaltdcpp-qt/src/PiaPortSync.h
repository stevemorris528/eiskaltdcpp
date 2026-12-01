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
// tool (piactl) for that port and keeps the client's TCP and UDP port
// settings equal to it and the TLS port to it + 1, saving them when it changes.
// It changes nothing else: connection mode, external IP, auto-detection and
// all other connection settings stay as the user set them.

#include "dcpp/stdinc.h"
#include "dcpp/Singleton.h"

#include <QObject>
#include <QProcess>
#include <QString>
#include <QTimer>

// Keys in the Qt client's own settings (WulforSettings).
#define WB_PIA_SYNC_ENABLED         "pia-sync/enabled"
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

    void finishQuery(bool ok, const QString &value);
    void applyPort(int port);
    void log(const QString &msg);
    void logOnce(const QString &msg);

    QTimer pollTimer;
    QTimer timeoutTimer;
    QProcess *proc;
    bool querying;

    QString piactl;
    bool enabled;

    // Remember the last message so the log isn't flooded every poll.
    QString lastLogged;
};
