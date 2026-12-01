/***************************************************************************
*                                                                         *
*   This program is free software; you can redistribute it and/or modify  *
*   it under the terms of the GNU General Public License as published by  *
*   the Free Software Foundation; either version 3 of the License, or     *
*   (at your option) any later version.                                   *
*                                                                         *
***************************************************************************/

#pragma once

#include <QWidget>
#include <QIntValidator>
#include <QEvent>
#include <QKeyEvent>

#include "ui_UISettingsConnection.h"
#include "SettingsInterface.h"

class QCheckBox;
class QLineEdit;
class QSpinBox;

class SettingsConnection :
        public QWidget,
        private Ui::UISettingsConnection
{
    Q_OBJECT
public:
    SettingsConnection(QWidget* = nullptr);

public slots:
    void ok();

protected:
    virtual bool eventFilter(QObject*, QEvent*);

private slots:
    void slotToggleIncomming();
    void slotToggleOutgoing();
    void slotPiaToggled(bool);
    void slotPiaBrowse();

private:
    void init();
    void initPiaTab();
    void okPiaTab();

    // "PIA VPN" tab (built in code, see initPiaTab()).
    QCheckBox *pia_enabled;
    QCheckBox *pia_passive;
    QLineEdit *pia_path;
    QSpinBox  *pia_poll;

    bool validateIp(QString&);
    void showMsg(QString, QWidget* = nullptr);

    bool dirty;

    int old_tcp, old_udp, old_tls
#ifdef WITH_DHT
        , old_dht
#endif
        ;
};
