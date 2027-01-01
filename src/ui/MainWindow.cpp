#include "ui/MainWindow.h"

#include <QApplication>
#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDoubleSpinBox>
#include <QElapsedTimer>
#include <QFile>
#include <QFontDatabase>
#include <QFormLayout>
#include <QFrame>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QRandomGenerator>
#include <QRegularExpressionValidator>
#include <QScrollArea>
#include <QSettings>
#include <QSlider>
#include <QSpinBox>
#include <QSplitter>
#include <QStackedWidget>
#include <QStatusBar>
#include <QStyle>
#include <QTabWidget>
#include <QTableWidget>
#include <QTextEdit>
#include <QTimer>
#include <QVBoxLayout>

#include <cmath>

namespace {

const int kFeedLimit = 400;      // rows kept in live feed
const int kShowLimit = 3000;     // rows shown in inspector

// small dialog for MySQL settings
class ConnectionDialog : public QDialog {
public:
    ConnectionDialog(const ConnectionSettings& s, QWidget* parent) : QDialog(parent) {
        setWindowTitle(QStringLiteral("Connect to MySQL"));
        setMinimumWidth(420);
        auto* form = new QFormLayout;

        driver_ = new QComboBox;
        for (const QString& d : {QStringLiteral("QMYSQL"), QStringLiteral("QODBC")}) {
            bool ok = DatabaseManager::driverAvailable(d);
            driver_->addItem(ok ? d : d + QStringLiteral("  (not installed)"), d);
        }
        driver_->setCurrentIndex(s.driver == QLatin1String("QODBC") ? 1 : 0);
        host_ = new QLineEdit(s.host);
        port_ = new QSpinBox;
        port_->setRange(1, 65535);
        port_->setValue(s.port);
        db_ = new QLineEdit(s.database);
        user_ = new QLineEdit(s.user);
        pass_ = new QLineEdit(s.password);
        pass_->setEchoMode(QLineEdit::Password);
        odbc_ = new QLineEdit(s.odbcDriver);
        odbc_->setToolTip(QStringLiteral("Exact name from Windows 'ODBC Data Sources (64-bit)' > Drivers"));
        remember_ = new QCheckBox(QStringLiteral("Save password in config.ini (plain text)"));
        remember_->setChecked(s.savePassword);

        form->addRow(QStringLiteral("Driver"), driver_);
        form->addRow(QStringLiteral("Host"), host_);
        form->addRow(QStringLiteral("Port"), port_);
        form->addRow(QStringLiteral("Database"), db_);
        form->addRow(QStringLiteral("User"), user_);
        form->addRow(QStringLiteral("Password"), pass_);
        form->addRow(QStringLiteral("ODBC driver name"), odbc_);
        form->addRow(QString(), remember_);

        auto* info = new QLabel(QStringLiteral("Drivers in this Qt build: %1")
                                    .arg(DatabaseManager::availableDrivers().join(QStringLiteral(", "))));
        info->setWordWrap(true);
        info->setObjectName(QStringLiteral("hintLabel"));

        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        buttons->button(QDialogButtonBox::Ok)->setText(QStringLiteral("Connect"));
        connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);

        auto toggle = [this]() { odbc_->setEnabled(driver_->currentData().toString() == QLatin1String("QODBC")); };
        connect(driver_, &QComboBox::currentIndexChanged, this, toggle);
        toggle();

        auto* lay = new QVBoxLayout(this);
        lay->addLayout(form);
        lay->addWidget(info);
        lay->addWidget(buttons);
    }

    ConnectionSettings settings() const {
        ConnectionSettings s;
        s.driver = driver_->currentData().toString();
        s.host = host_->text().trimmed();
        s.port = port_->value();
        s.database = db_->text().trimmed();
        s.user = user_->text().trimmed();
        s.password = pass_->text();
        s.odbcDriver = odbc_->text().trimmed();
        s.savePassword = remember_->isChecked();
        return s;
    }

private:
    QComboBox* driver_;
    QLineEdit* host_;
    QSpinBox* port_;
    QLineEdit* db_;
    QLineEdit* user_;
    QLineEdit* pass_;
    QLineEdit* odbc_;
    QCheckBox* remember_;
};

QTableWidgetItem* cell(const QString& text) {
    auto* it = new QTableWidgetItem(text);
    it->setFlags(it->flags() & ~Qt::ItemIsEditable);
    return it;
}

QTableWidgetItem* numCell(double v, int decimals = 0) {
    auto* it = new QTableWidgetItem;
    if (decimals == 0) it->setData(Qt::DisplayRole, static_cast<qlonglong>(v));
    else it->setData(Qt::DisplayRole, QString::number(v, 'f', decimals).toDouble());
    it->setFlags(it->flags() & ~Qt::ItemIsEditable);
    return it;
}

QTableWidget* makeTable(const QStringList& headers) {
    auto* t = new QTableWidget;
    t->setColumnCount(headers.size());
    t->setHorizontalHeaderLabels(headers);
    t->setAlternatingRowColors(true);
    t->setSelectionBehavior(QAbstractItemView::SelectRows);
    t->setEditTriggers(QAbstractItemView::NoEditTriggers);
    t->verticalHeader()->setVisible(false);
    t->horizontalHeader()->setStretchLastSection(true);
    t->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    return t;
}

QLabel* hint(const QString& text) {
    auto* l = new QLabel(text);
    l->setObjectName(QStringLiteral("hintLabel"));
    l->setWordWrap(true);
    return l;
}

} // namespace

MainWindow::MainWindow(ThemeManager* theme, QWidget* parent) : QMainWindow(parent), theme_(theme) {
    setWindowTitle(QStringLiteral("PacketPulse - Network Traffic Simulator & Anomaly Audit System"));
    resize(1400, 880);

    simTimer_ = new QTimer(this);
    simTimer_->setInterval(30);
    connect(simTimer_, &QTimer::timeout, this, &MainWindow::simulationTick);

    pingTimer_ = new QTimer(this);
    pingTimer_->setInterval(15000);
    connect(pingTimer_, &QTimer::timeout, this, &MainWindow::pingDatabase);

    tabs_ = new QTabWidget;
    tabs_->addTab(buildTopologyTab(), QStringLiteral("Network Topology"));
    tabs_->addTab(buildInspectorTab(), QStringLiteral("Data Structures Inspector"));
    tabs_->addTab(buildDashboardTab(), QStringLiteral("Dashboard"));
    tabs_->addTab(buildAlertsTab(), QStringLiteral("Alerts && Incidents"));
    tabs_->addTab(buildAuditTab(), QStringLiteral("SQL Audit Reports"));
    tabs_->addTab(buildSettingsTab(), QStringLiteral("Settings"));
    tabs_->setCurrentIndex(2);  // dashboard in the middle
    setCentralWidget(tabs_);

    sbDb_ = new QLabel;
    sbBuffer_ = new QLabel(QStringLiteral("Buffer: 0 packets"));
    statusBar()->addPermanentWidget(sbBuffer_);
    statusBar()->addPermanentWidget(sbDb_);

    loadUiSettings();
    interfaces_ = TrafficSimulator::demoInterfaces();
    refreshTopology();
    resetMetrics();
    updateInspectorMode();
    updateDbIndicator();

    // warn once if no MySQL driver
    QTimer::singleShot(200, this, [this]() {
        if (!DatabaseManager::driverAvailable(QStringLiteral("QMYSQL"))
            && !DatabaseManager::driverAvailable(QStringLiteral("QODBC"))) {
            QMessageBox::warning(this, QStringLiteral("No MySQL driver"),
                QStringLiteral("Neither QMYSQL nor QODBC is available in this Qt build.\n\n"
                               "PacketPulse will run in offline demo mode (built-in topology and rules). "
                               "Simulations still work, but saving, alerts history and SQL audits need MySQL.\n\n"
                               "See README.md section 'QMYSQL driver' to fix this."));
            return;
        }
        // auto connect if config.ini exists
        ConnectionSettings s = DatabaseManager::loadSettings();
        if (QFile::exists(DatabaseManager::configPath())) {
            if (!DatabaseManager::driverAvailable(s.driver)) {
                QMessageBox::warning(this, QStringLiteral("Driver missing"),
                    QStringLiteral("config.ini asks for %1 but it is not installed.\nAvailable: %2\n\n"
                                   "Use Connect DB to pick another driver.")
                        .arg(s.driver, DatabaseManager::availableDrivers().join(QStringLiteral(", "))));
                return;
            }
            connectWith(s, true);
        } else {
            status(QStringLiteral("Offline demo mode. Click 'Connect DB' to use MySQL."), 10000);
        }
    });
}

MainWindow::~MainWindow() {
    simTimer_->stop();
    db_.disconnect();
}

void MainWindow::closeEvent(QCloseEvent* event) {
    if (sim_.buffer().size() > 0 && !sessionSaved_ && db_.isConnected() && !simTimer_->isActive()) {
        auto ans = QMessageBox::question(this, QStringLiteral("Unsaved session"),
                                         QStringLiteral("The last simulation is not saved to MySQL. Quit anyway?"));
        if (ans != QMessageBox::Yes) {
            event->ignore();
            return;
        }
    }
    simTimer_->stop();
    saveUiSettings();
    event->accept();
}

// ---------- tab: topology ----------

QWidget* MainWindow::buildTopologyTab() {
    auto* page = new QWidget;
    auto* lay = new QVBoxLayout(page);
    topologyHint_ = hint(QString());
    lay->addWidget(topologyHint_);

    auto* inner = new QTabWidget;
    lay->addWidget(inner, 1);

    // subnets
    {
        auto* w = new QWidget;
        auto* h = new QHBoxLayout(w);
        subnetTable_ = makeTable({QStringLiteral("ID"), QStringLiteral("Name"), QStringLiteral("CIDR"),
                                  QStringLiteral("VLAN"), QStringLiteral("Description")});
        h->addWidget(subnetTable_, 3);
        auto* box = new QGroupBox(QStringLiteral("Add Subnet"));
        auto* f = new QFormLayout(box);
        subnetName_ = new QLineEdit;
        subnetCidr_ = new QLineEdit;
        subnetCidr_->setPlaceholderText(QStringLiteral("10.20.0.0/24"));
        subnetCidr_->setValidator(new QRegularExpressionValidator(
            QRegularExpression(QStringLiteral("^[0-9a-fA-F:.]+/\\d{1,3}$")), subnetCidr_));
        subnetVlan_ = new QSpinBox;
        subnetVlan_->setRange(1, 4094);
        subnetVlan_->setValue(50);
        subnetDesc_ = new QLineEdit;
        subnetDesc_->setMaxLength(500);
        auto* btn = new QPushButton(QStringLiteral("Add Subnet"));
        connect(btn, &QPushButton::clicked, this, &MainWindow::addSubnet);
        f->addRow(QStringLiteral("Name"), subnetName_);
        f->addRow(QStringLiteral("CIDR block"), subnetCidr_);
        f->addRow(QStringLiteral("VLAN ID"), subnetVlan_);
        f->addRow(QStringLiteral("Description"), subnetDesc_);
        f->addRow(btn);
        h->addWidget(box, 1);
        inner->addTab(w, QStringLiteral("Subnets"));
    }

    // devices with subtype fields
    {
        auto* w = new QWidget;
        auto* h = new QHBoxLayout(w);
        deviceTable_ = makeTable({QStringLiteral("ID"), QStringLiteral("Hostname"), QStringLiteral("Type"),
                                  QStringLiteral("OS"), QStringLiteral("Active"), QStringLiteral("Subnet"),
                                  QStringLiteral("Subtype details")});
        h->addWidget(deviceTable_, 3);
        auto* box = new QGroupBox(QStringLiteral("Add Device"));
        auto* f = new QFormLayout(box);
        devHostname_ = new QLineEdit;
        devType_ = new QComboBox;
        devType_->addItems({QStringLiteral("Host"), QStringLiteral("Router"), QStringLiteral("Firewall")});
        devOs_ = new QLineEdit;
        devActive_ = new QCheckBox(QStringLiteral("Active"));
        devActive_->setChecked(true);
        devSubnet_ = new QComboBox;

        devSubtype_ = new QStackedWidget;
        auto* hostPage = new QWidget;
        auto* hf = new QFormLayout(hostPage);
        hostDept_ = new QLineEdit;
        hostEndpoint_ = new QLineEdit(QStringLiteral("Workstation"));
        hf->addRow(QStringLiteral("Owner dept"), hostDept_);
        hf->addRow(QStringLiteral("Endpoint type"), hostEndpoint_);
        auto* routerPage = new QWidget;
        auto* rf = new QFormLayout(routerPage);
        routerProto_ = new QComboBox;
        routerProto_->addItems({QStringLiteral("OSPF"), QStringLiteral("BGP"), QStringLiteral("RIP"),
                                QStringLiteral("EIGRP"), QStringLiteral("IS-IS")});
        routerMax_ = new QSpinBox;
        routerMax_->setRange(1, 2000000);
        routerMax_->setValue(10000);
        rf->addRow(QStringLiteral("Routing protocol"), routerProto_);
        rf->addRow(QStringLiteral("Max routes"), routerMax_);
        auto* fwPage = new QWidget;
        auto* ff = new QFormLayout(fwPage);
        fwMode_ = new QComboBox;
        fwMode_->addItems({QStringLiteral("Stateful"), QStringLiteral("Stateless"), QStringLiteral("Next-Gen DPI"),
                           QStringLiteral("Proxy")});
        fwMax_ = new QSpinBox;
        fwMax_->setRange(1, 1000000);
        fwMax_->setValue(2000);
        ff->addRow(QStringLiteral("Inspection mode"), fwMode_);
        ff->addRow(QStringLiteral("Max rules"), fwMax_);
        devSubtype_->addWidget(hostPage);
        devSubtype_->addWidget(routerPage);
        devSubtype_->addWidget(fwPage);
        connect(devType_, &QComboBox::currentIndexChanged, devSubtype_, &QStackedWidget::setCurrentIndex);

        auto* btn = new QPushButton(QStringLiteral("Add Device"));
        connect(btn, &QPushButton::clicked, this, &MainWindow::addDevice);
        f->addRow(QStringLiteral("Hostname"), devHostname_);
        f->addRow(QStringLiteral("Type"), devType_);
        f->addRow(QStringLiteral("OS version"), devOs_);
        f->addRow(QString(), devActive_);
        f->addRow(QStringLiteral("Subnet"), devSubnet_);
        f->addRow(devSubtype_);
        f->addRow(btn);
        h->addWidget(box, 1);
        inner->addTab(w, QStringLiteral("Devices"));
    }

    // interfaces
    {
        auto* w = new QWidget;
        auto* h = new QHBoxLayout(w);
        interfaceTable_ = makeTable({QStringLiteral("ID"), QStringLiteral("Device"), QStringLiteral("Name"),
                                     QStringLiteral("IP"), QStringLiteral("MAC"), QStringLiteral("Mbps"),
                                     QStringLiteral("Status")});
        h->addWidget(interfaceTable_, 3);
        auto* box = new QGroupBox(QStringLiteral("Add Interface"));
        auto* f = new QFormLayout(box);
        ifDevice_ = new QComboBox;
        ifName_ = new QLineEdit;
        ifName_->setMaxLength(32);
        ifIp_ = new QLineEdit;
        ifIp_->setPlaceholderText(QStringLiteral("10.10.0.50"));
        ifIp_->setValidator(new QRegularExpressionValidator(
            QRegularExpression(QStringLiteral("^[0-9a-fA-F:.]{2,45}$")), ifIp_));
        ifMac_ = new QLineEdit;
        ifMac_->setInputMask(QStringLiteral("HH:HH:HH:HH:HH:HH;_"));
        ifBandwidth_ = new QSpinBox;
        ifBandwidth_->setRange(1, 400000);
        ifBandwidth_->setValue(1000);
        ifStatus_ = new QComboBox;
        ifStatus_->addItems({QStringLiteral("Up"), QStringLiteral("Down"), QStringLiteral("Degraded")});
        auto* btn = new QPushButton(QStringLiteral("Add Interface"));
        connect(btn, &QPushButton::clicked, this, &MainWindow::addInterface);
        f->addRow(QStringLiteral("Device"), ifDevice_);
        f->addRow(QStringLiteral("Name"), ifName_);
        f->addRow(QStringLiteral("IP address"), ifIp_);
        f->addRow(QStringLiteral("MAC address"), ifMac_);
        f->addRow(QStringLiteral("Bandwidth (Mbps)"), ifBandwidth_);
        f->addRow(QStringLiteral("Status"), ifStatus_);
        f->addRow(btn);
        h->addWidget(box, 1);
        inner->addTab(w, QStringLiteral("Interfaces"));
    }

    auto* refresh = new QPushButton(QStringLiteral("Refresh from MySQL"));
    connect(refresh, &QPushButton::clicked, this, [this]() {
        if (requireDb(QStringLiteral("refresh the topology"))) refreshAllFromDb();
    });
    auto* row = new QHBoxLayout;
    row->addStretch();
    row->addWidget(refresh);
    lay->addLayout(row);
    return page;
}

void MainWindow::refreshTopology() {
    const bool online = db_.isConnected();
    if (online) {
        subnets_ = db_.loadSubnets();
        devices_ = db_.loadDevices();
        interfaces_ = db_.loadInterfaces();
        topologyHint_->setText(QStringLiteral("Live topology from MySQL. Devices use class table inheritance: "
                                              "a devices row plus exactly one hosts / routers / firewalls row."));
    } else {
        subnets_.clear();
        devices_.clear();
        interfaces_ = TrafficSimulator::demoInterfaces();
        topologyHint_->setText(QStringLiteral("Offline: showing the built-in demo interfaces (same as 02_seed.sql). "
                                              "Connect to MySQL to view and add subnets, devices and interfaces."));
    }
    usingDemoTopology_ = !online;

    subnetTable_->setSortingEnabled(false);
    subnetTable_->setRowCount(subnets_.size());
    for (int r = 0; r < subnets_.size(); ++r) {
        const Subnet& s = subnets_[r];
        subnetTable_->setItem(r, 0, numCell(s.id));
        subnetTable_->setItem(r, 1, cell(s.name));
        subnetTable_->setItem(r, 2, cell(s.cidr));
        subnetTable_->setItem(r, 3, numCell(s.vlanId));
        subnetTable_->setItem(r, 4, cell(s.description));
    }
    subnetTable_->setSortingEnabled(true);

    deviceTable_->setSortingEnabled(false);
    deviceTable_->setRowCount(devices_.size());
    for (int r = 0; r < devices_.size(); ++r) {
        const Device& d = devices_[r];
        QString detail;
        if (d.type == QLatin1String("Host")) detail = QStringLiteral("%1 / %2").arg(d.ownerDepartment, d.endpointType);
        else if (d.type == QLatin1String("Router")) detail = QStringLiteral("%1, max %2 routes").arg(d.routingProtocol).arg(d.maxRoutes);
        else detail = QStringLiteral("%1, max %2 rules").arg(d.inspectionMode).arg(d.maxRules);
        deviceTable_->setItem(r, 0, numCell(d.id));
        deviceTable_->setItem(r, 1, cell(d.hostname));
        deviceTable_->setItem(r, 2, cell(d.type));
        deviceTable_->setItem(r, 3, cell(d.osVersion));
        deviceTable_->setItem(r, 4, cell(d.active ? QStringLiteral("Yes") : QStringLiteral("No")));
        deviceTable_->setItem(r, 5, cell(d.subnetName));
        deviceTable_->setItem(r, 6, cell(detail));
    }
    deviceTable_->setSortingEnabled(true);

    interfaceTable_->setSortingEnabled(false);
    interfaceTable_->setRowCount(interfaces_.size());
    for (int r = 0; r < interfaces_.size(); ++r) {
        const Interface& i = interfaces_[r];
        interfaceTable_->setItem(r, 0, numCell(i.id));
        interfaceTable_->setItem(r, 1, cell(QStringLiteral("%1 (%2)").arg(i.hostname, i.deviceType)));
        interfaceTable_->setItem(r, 2, cell(i.name));
        interfaceTable_->setItem(r, 3, cell(i.ip));
        interfaceTable_->setItem(r, 4, cell(i.mac));
        interfaceTable_->setItem(r, 5, numCell(i.bandwidthMbps));
        interfaceTable_->setItem(r, 6, cell(i.status));
    }
    interfaceTable_->setSortingEnabled(true);
    for (QTableWidget* t : {subnetTable_, deviceTable_, interfaceTable_}) t->resizeColumnsToContents();

    devSubnet_->clear();
    for (const Subnet& s : subnets_) devSubnet_->addItem(QStringLiteral("%1 (%2)").arg(s.name, s.cidr), s.id);
    ifDevice_->clear();
    for (const Device& d : devices_) ifDevice_->addItem(QStringLiteral("%1 [%2]").arg(d.hostname, d.type), d.id);

    if (topologySource_) {
        topologySource_->setText(online ? QStringLiteral("Topology: MySQL (%1 interfaces)").arg(interfaces_.size())
                                        : QStringLiteral("Topology: built-in demo (%1 interfaces)").arg(interfaces_.size()));
    }
}

void MainWindow::addSubnet() {
    if (!requireDb(QStringLiteral("add a subnet"))) return;
    Subnet s;
    s.name = subnetName_->text().trimmed();
    s.cidr = subnetCidr_->text().trimmed();
    s.vlanId = subnetVlan_->value();
    s.description = subnetDesc_->text().trimmed();
    if (s.name.isEmpty() || s.cidr.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("Add Subnet"), QStringLiteral("Name and CIDR block are required."));
        return;
    }
    QString err;
    if (!db_.addSubnet(s, &err)) {
        QMessageBox::warning(this, QStringLiteral("Add Subnet failed"), err);
        return;
    }
    subnetName_->clear();
    subnetCidr_->clear();
    subnetDesc_->clear();
    refreshTopology();
    status(QStringLiteral("Subnet %1 added.").arg(s.name));
}

void MainWindow::addDevice() {
    if (!requireDb(QStringLiteral("add a device"))) return;
    if (devSubnet_->count() == 0) {
        QMessageBox::warning(this, QStringLiteral("Add Device"), QStringLiteral("Add a subnet first."));
        return;
    }
    Device d;
    d.hostname = devHostname_->text().trimmed();
    d.type = devType_->currentText();
    d.osVersion = devOs_->text().trimmed();
    d.active = devActive_->isChecked();
    d.subnetId = devSubnet_->currentData().toInt();
    d.ownerDepartment = hostDept_->text().trimmed();
    d.endpointType = hostEndpoint_->text().trimmed().isEmpty() ? QStringLiteral("Workstation") : hostEndpoint_->text().trimmed();
    d.routingProtocol = routerProto_->currentText();
    d.maxRoutes = routerMax_->value();
    d.inspectionMode = fwMode_->currentText();
    d.maxRules = fwMax_->value();
    if (d.hostname.isEmpty() || d.osVersion.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("Add Device"), QStringLiteral("Hostname and OS version are required."));
        return;
    }
    if (d.type == QLatin1String("Host") && d.ownerDepartment.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("Add Device"), QStringLiteral("Hosts need an owner department."));
        return;
    }
    QString err;
    if (!db_.addDevice(d, &err)) {
        QMessageBox::warning(this, QStringLiteral("Add Device failed"), err);
        return;
    }
    devHostname_->clear();
    devOs_->clear();
    hostDept_->clear();
    refreshTopology();
    status(QStringLiteral("%1 %2 added (devices + %3 row in one transaction).")
               .arg(d.type, d.hostname, d.type.toLower() + QLatin1Char('s')));
}

void MainWindow::addInterface() {
    if (!requireDb(QStringLiteral("add an interface"))) return;
    if (ifDevice_->count() == 0) {
        QMessageBox::warning(this, QStringLiteral("Add Interface"), QStringLiteral("Add a device first."));
        return;
    }
    Interface i;
    i.deviceId = ifDevice_->currentData().toInt();
    i.name = ifName_->text().trimmed();
    i.ip = ifIp_->text().trimmed();
    i.mac = ifMac_->text().toUpper();
    i.bandwidthMbps = ifBandwidth_->value();
    i.status = ifStatus_->currentText();
    if (i.name.isEmpty() || i.ip.isEmpty() || !ifMac_->hasAcceptableInput()) {
        QMessageBox::warning(this, QStringLiteral("Add Interface"), QStringLiteral("Name, IP and a full MAC address are required."));
        return;
    }
    QString err;
    if (!db_.addInterface(i, &err)) {
        QMessageBox::warning(this, QStringLiteral("Add Interface failed"), err);
        return;
    }
    ifName_->clear();
    ifIp_->clear();
    ifMac_->clear();
    refreshTopology();
    status(QStringLiteral("Interface %1 added.").arg(i.name));
}

// ---------- tab: inspector ----------

QWidget* MainWindow::buildInspectorTab() {
    auto* page = new QWidget;
    auto* lay = new QVBoxLayout(page);

    auto* title = new QLabel(QStringLiteral("AVL Tree Inspector"));
    title->setObjectName(QStringLiteral("titleLabel"));
    lay->addWidget(title);
    lay->addWidget(hint(QStringLiteral("Every simulated packet lives once in the DoublyLinkedList buffer. Two AVL trees "
                                       "store pointers to those packets: one keyed by timestamp, one by packet size. "
                                       "Lookups below run on the live trees from the last simulation.")));

    auto* controls = new QGroupBox(QStringLiteral("Query"));
    auto* g = new QGridLayout(controls);
    indexChoice_ = new QComboBox;
    indexChoice_->addItem(QStringLiteral("Packet size (bytes)"));
    indexChoice_->addItem(QStringLiteral("Timestamp (ms from session start)"));
    connect(indexChoice_, &QComboBox::currentIndexChanged, this, &MainWindow::updateInspectorMode);

    rangeMin_ = new QDoubleSpinBox;
    rangeMax_ = new QDoubleSpinBox;
    searchKey_ = new QDoubleSpinBox;
    rangeUnit_ = new QLabel;
    keyHint_ = hint(QString());

    auto* rangeBtn = new QPushButton(QStringLiteral("AVL Range Query"));
    auto* searchBtn = new QPushButton(QStringLiteral("AVL Search"));
    auto* inorderBtn = new QPushButton(QStringLiteral("Show In-Order"));
    auto* testBtn = new QPushButton(QStringLiteral("Run Self-Test"));
    connect(rangeBtn, &QPushButton::clicked, this, &MainWindow::runAvlRange);
    connect(searchBtn, &QPushButton::clicked, this, &MainWindow::runAvlSearch);
    connect(inorderBtn, &QPushButton::clicked, this, &MainWindow::showInOrder);
    connect(testBtn, &QPushButton::clicked, this, &MainWindow::runSelfTest);

    g->addWidget(new QLabel(QStringLiteral("Index")), 0, 0);
    g->addWidget(indexChoice_, 0, 1, 1, 3);
    g->addWidget(new QLabel(QStringLiteral("Range min")), 1, 0);
    g->addWidget(rangeMin_, 1, 1);
    g->addWidget(new QLabel(QStringLiteral("max")), 1, 2);
    g->addWidget(rangeMax_, 1, 3);
    g->addWidget(rangeUnit_, 1, 4);
    g->addWidget(rangeBtn, 1, 5);
    g->addWidget(new QLabel(QStringLiteral("Exact key")), 2, 0);
    g->addWidget(searchKey_, 2, 1);
    g->addWidget(searchBtn, 2, 5);
    g->addWidget(inorderBtn, 0, 5);
    g->addWidget(testBtn, 2, 3);
    g->addWidget(keyHint_, 3, 0, 1, 6);
    lay->addWidget(controls);

    lookupResult_ = new QLabel(QStringLiteral("Run a simulation on the Dashboard, then query the trees here."));
    lookupResult_->setObjectName(QStringLiteral("titleLabel"));
    lookupResult_->setStyleSheet(QStringLiteral("font-size: 14px;"));
    lookupResult_->setWordWrap(true);
    lay->addWidget(lookupResult_);

    auto* split = new QSplitter(Qt::Horizontal);
    inspectorTable_ = makeTable({QStringLiteral("#"), QStringLiteral("t (ms)"), QStringLiteral("Size"),
                                 QStringLiteral("Proto"), QStringLiteral("Source"), QStringLiteral("Destination"),
                                 QStringLiteral("Status"), QStringLiteral("Alerts")});
    connect(inspectorTable_, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
        // copy key into search box
        int col = indexChoice_->currentIndex() == 0 ? 2 : 1;
        if (auto* it = inspectorTable_->item(row, col)) searchKey_->setValue(it->data(Qt::DisplayRole).toDouble());
    });
    split->addWidget(inspectorTable_);

    auto* right = new QWidget;
    auto* rl = new QVBoxLayout(right);
    rl->setContentsMargins(0, 0, 0, 0);
    treeStats_ = new QLabel;
    treeStats_->setWordWrap(true);
    rl->addWidget(treeStats_);
    rl->addWidget(new QLabel(QStringLiteral("Top 5 levels (sideways, root on the left):")));
    treePreview_ = new QPlainTextEdit;
    treePreview_->setReadOnly(true);
    treePreview_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    treePreview_->setLineWrapMode(QPlainTextEdit::NoWrap);
    rl->addWidget(treePreview_, 1);
    split->addWidget(right);
    split->setStretchFactor(0, 3);
    split->setStretchFactor(1, 2);
    lay->addWidget(split, 1);
    return page;
}

QString MainWindow::offsetText(qint64 us) const {
    return QString::number((us - sim_.startUs()) / 1000.0, 'f', 3);
}

void MainWindow::updateInspectorMode() {
    const bool bySize = indexChoice_->currentIndex() == 0;
    for (QDoubleSpinBox* b : {rangeMin_, rangeMax_, searchKey_}) {
        b->setDecimals(bySize ? 0 : 3);
        b->setRange(bySize ? 20 : 0, bySize ? 65535 : 1e9);
        b->setSingleStep(bySize ? 10 : 50);
    }
    rangeUnit_->setText(bySize ? QStringLiteral("bytes") : QStringLiteral("ms"));

    if (sim_.buffer().isEmpty()) {
        keyHint_->setText(QStringLiteral("Trees are empty."));
        if (bySize) { rangeMin_->setValue(40); rangeMax_->setValue(100); searchKey_->setValue(60); }
        else { rangeMin_->setValue(0); rangeMax_->setValue(500); searchKey_->setValue(0); }
    } else if (bySize) {
        int lo = 0, hi = 0;
        sim_.sizeIndex().minKey(lo);
        sim_.sizeIndex().maxKey(hi);
        keyHint_->setText(QStringLiteral("Size keys span %1 to %2 bytes (%3 distinct keys). Narrow ranges show the "
                                         "O(log n + k) advantage best. Double-click a row to copy its key.")
                              .arg(lo).arg(hi).arg(sim_.sizeIndex().nodeCount()));
        rangeMin_->setValue(1000);
        rangeMax_->setValue(1100);
        searchKey_->setValue(lo);
    } else {
        qint64 lo = 0, hi = 0;
        sim_.timeIndex().minKey(lo);
        sim_.timeIndex().maxKey(hi);
        keyHint_->setText(QStringLiteral("Timestamp keys span %1 to %2 ms after session start. Stored as epoch microseconds. "
                                         "Double-click a row to copy its key.")
                              .arg(offsetText(lo), offsetText(hi)));
        rangeMin_->setValue(0);
        rangeMax_->setValue((hi - sim_.startUs()) / 1000.0 / 50.0);
        searchKey_->setValue((lo - sim_.startUs()) / 1000.0);
    }
    refreshTreePreview();
}

void MainWindow::showPacketRows(const DoublyLinkedList<Packet*>& list, int limit) {
    inspectorTable_->setSortingEnabled(false);
    inspectorTable_->setUpdatesEnabled(false);
    int n = static_cast<int>(list.size()) < limit ? static_cast<int>(list.size()) : limit;
    inspectorTable_->setRowCount(n);
    int r = 0;
    for (auto* node = list.head(); node != nullptr && r < n; node = node->next, ++r) {
        const Packet& p = *node->data;
        inspectorTable_->setItem(r, 0, numCell(p.localId));
        inspectorTable_->setItem(r, 1, numCell((p.timestampUs - sim_.startUs()) / 1000.0, 3));
        inspectorTable_->setItem(r, 2, numCell(p.sizeBytes));
        inspectorTable_->setItem(r, 3, cell(protocolToString(p.protocol)));
        QString sp = p.srcPort() >= 0 ? QStringLiteral(":%1").arg(p.srcPort()) : QString();
        QString dp = p.dstPort() >= 0 ? QStringLiteral(":%1").arg(p.dstPort()) : QString();
        inspectorTable_->setItem(r, 4, cell(p.srcIp + sp));
        inspectorTable_->setItem(r, 5, cell(p.dstIp + dp));
        inspectorTable_->setItem(r, 6, cell(statusToString(p.status)));
        inspectorTable_->setItem(r, 7, numCell(p.alertCount));
    }
    inspectorTable_->resizeColumnsToContents();
    inspectorTable_->setUpdatesEnabled(true);
}

void MainWindow::runAvlRange() {
    if (sim_.buffer().isEmpty()) {
        QMessageBox::information(this, QStringLiteral("AVL Range Query"), QStringLiteral("Run a simulation first."));
        return;
    }
    const bool bySize = indexChoice_->currentIndex() == 0;
    QElapsedTimer t;
    DoublyLinkedList<Packet*> result;
    double avlUs = 0, scanUs = 0;
    int scanHits = 0;

    if (bySize) {
        int lo = static_cast<int>(rangeMin_->value());
        int hi = static_cast<int>(rangeMax_->value());
        // best of 5 runs each
        for (int run = 0; run < 5; ++run) {
            t.start();
            result = sim_.sizeIndex().rangeQuery(lo, hi);
            double a = t.nsecsElapsed() / 1000.0;
            avlUs = run == 0 ? a : qMin(avlUs, a);
            // same query by linear scan
            t.restart();
            DoublyLinkedList<Packet*> scan;
            for (auto* n = sim_.buffer().head(); n != nullptr; n = n->next) {
                if (n->data.sizeBytes >= lo && n->data.sizeBytes <= hi) scan.pushBack(&n->data);
            }
            double b = t.nsecsElapsed() / 1000.0;
            scanUs = run == 0 ? b : qMin(scanUs, b);
            scanHits = static_cast<int>(scan.size());
        }
    } else {
        qint64 lo = sim_.startUs() + static_cast<qint64>(rangeMin_->value() * 1000.0);
        qint64 hi = sim_.startUs() + static_cast<qint64>(rangeMax_->value() * 1000.0);
        for (int run = 0; run < 5; ++run) {
            t.start();
            result = sim_.timeIndex().rangeQuery(lo, hi);
            double a = t.nsecsElapsed() / 1000.0;
            avlUs = run == 0 ? a : qMin(avlUs, a);
            t.restart();
            DoublyLinkedList<Packet*> scan;
            for (auto* n = sim_.buffer().head(); n != nullptr; n = n->next) {
                if (n->data.timestampUs >= lo && n->data.timestampUs <= hi) scan.pushBack(&n->data);
            }
            double b = t.nsecsElapsed() / 1000.0;
            scanUs = run == 0 ? b : qMin(scanUs, b);
            scanHits = static_cast<int>(scan.size());
        }
    }
    showPacketRows(result, kShowLimit);
    lookupResult_->setText(QStringLiteral("Range [%1, %2] %3: %4 packets in %5 µs via AVL (sorted, skips subtrees) vs %6 µs scanning "
                                          "the whole list (%7 hits, unsorted). Best of 5 runs. %8")
                               .arg(rangeMin_->text(), rangeMax_->text(), rangeUnit_->text())
                               .arg(result.size()).arg(avlUs, 0, 'f', 2).arg(scanUs, 0, 'f', 2).arg(scanHits)
                               .arg(result.size() > static_cast<std::size_t>(kShowLimit)
                                        ? QStringLiteral("Showing first %1.").arg(kShowLimit) : QString()));
}

void MainWindow::runAvlSearch() {
    if (sim_.buffer().isEmpty()) {
        QMessageBox::information(this, QStringLiteral("AVL Search"), QStringLiteral("Run a simulation first."));
        return;
    }
    const bool bySize = indexChoice_->currentIndex() == 0;
    QElapsedTimer t;
    DoublyLinkedList<Packet*> result;
    double avlUs = 0;
    int steps = 0;
    if (bySize) {
        int key = static_cast<int>(searchKey_->value());
        t.start();
        result = sim_.sizeIndex().search(key);
        avlUs = t.nsecsElapsed() / 1000.0;
        steps = sim_.sizeIndex().getHeight();
    } else {
        qint64 key = sim_.startUs() + qRound64(searchKey_->value() * 1000.0);
        t.start();
        result = sim_.timeIndex().search(key);
        avlUs = t.nsecsElapsed() / 1000.0;
        steps = sim_.timeIndex().getHeight();
    }
    // same lookup by linear scan
    QElapsedTimer ts;
    ts.start();
    int scanHits = 0;
    for (auto* n = sim_.buffer().head(); n != nullptr; n = n->next) {
        bool hit = bySize ? n->data.sizeBytes == static_cast<int>(searchKey_->value())
                          : n->data.timestampUs == sim_.startUs() + qRound64(searchKey_->value() * 1000.0);
        if (hit) ++scanHits;
    }
    const double scanUs = ts.nsecsElapsed() / 1000.0;
    showPacketRows(result, kShowLimit);
    lookupResult_->setText((result.isEmpty()
        ? QStringLiteral("Key %1 %2 not found (%3 µs, at most %4 comparisons).")
              .arg(searchKey_->text(), rangeUnit_->text()).arg(avlUs, 0, 'f', 2).arg(steps)
        : QStringLiteral("Key %1 %2 found: %3 packet(s) share this key (%4 µs, at most %5 comparisons = tree height).")
              .arg(searchKey_->text(), rangeUnit_->text()).arg(result.size()).arg(avlUs, 0, 'f', 2).arg(steps))
        + QStringLiteral(" Linear scan of %1 list nodes: %2 µs (%3 hits).").arg(sim_.buffer().size()).arg(scanUs, 0, 'f', 2).arg(scanHits));
}

void MainWindow::showInOrder() {
    if (sim_.buffer().isEmpty()) {
        QMessageBox::information(this, QStringLiteral("In-Order"), QStringLiteral("Run a simulation first."));
        return;
    }
    const bool bySize = indexChoice_->currentIndex() == 0;
    QElapsedTimer t;
    t.start();
    DoublyLinkedList<Packet*> all = bySize ? sim_.sizeIndex().getInOrder() : sim_.timeIndex().getInOrder();
    double us = t.nsecsElapsed() / 1000.0;
    showPacketRows(all, kShowLimit);
    lookupResult_->setText(QStringLiteral("In-order traversal of the %1 tree: %2 packets in ascending key order (%3 µs).%4")
                               .arg(bySize ? QStringLiteral("size") : QStringLiteral("timestamp"))
                               .arg(all.size()).arg(us, 0, 'f', 2)
                               .arg(all.size() > static_cast<std::size_t>(kShowLimit)
                                        ? QStringLiteral(" Showing first %1.").arg(kShowLimit) : QString()));
}

// proves the structures work on big input
void MainWindow::runSelfTest() {
    QStringList lines;
    QElapsedTimer t;

    AVLTree<int, int> tree;
    QRandomGenerator rng(12345);
    const int n = 50000;
    t.start();
    for (int i = 0; i < n; ++i) tree.insert(static_cast<int>(rng.bounded(100000)), i);
    double insMs = t.nsecsElapsed() / 1e6;
    bool balanced = tree.isBalanced();
    int prevKey = -1;
    bool sorted = true;
    tree.forEachKey([&](int key, std::size_t) {
        if (key <= prevKey) sorted = false;
        prevKey = key;
    });
    std::size_t inorderCount = tree.getInOrder().size();
    lines << QStringLiteral("AVL: %1 random inserts in %2 ms").arg(n).arg(insMs, 0, 'f', 2)
          << QStringLiteral("     height %1 (log2 of %2 keys = %3)").arg(tree.getHeight()).arg(tree.nodeCount())
                 .arg(std::log2(static_cast<double>(tree.nodeCount())), 0, 'f', 1)
          << QStringLiteral("     balanced: %1, keys sorted: %2, in-order count: %3")
                 .arg(balanced ? QStringLiteral("YES") : QStringLiteral("NO"))
                 .arg(sorted ? QStringLiteral("YES") : QStringLiteral("NO")).arg(inorderCount)
          << QStringLiteral("     rotations: LL %1, RR %2, LR %3, RL %4 (single rotations %5)")
                 .arg(tree.llCases()).arg(tree.rrCases()).arg(tree.lrCases()).arg(tree.rlCases()).arg(tree.rotationCount());

    AVLTree<int, int> seq;
    for (int i = 0; i < n; ++i) seq.insert(i, i);
    lines << QStringLiteral("AVL: %1 sorted inserts -> height %2 (a plain BST would be %1)").arg(n).arg(seq.getHeight());

    DoublyLinkedList<int> list;
    for (int i = 0; i < 1000; ++i) list.pushBack(i);
    for (int i = 0; i < 10; ++i) list.pushFront(-i);
    int removed = 0;
    for (auto* node = list.head(); node != nullptr;) {
        auto* next = node->next;
        if (node->data % 2 == 0) { list.remove(node); ++removed; }
        node = next;
    }
    int sumF = 0, sumB = 0;
    list.forEach([&](int v) { sumF += v; });
    list.forEachReverse([&](int v) { sumB += v; });
    DoublyLinkedList<int> copy(list);
    DoublyLinkedList<int> moved(std::move(copy));
    int first = list.popFront();
    lines << QStringLiteral("DLL: removed %1 nodes in O(1) each, %2 left").arg(removed).arg(list.size() + 1)
          << QStringLiteral("     forward sum %1 = backward sum %2: %3").arg(sumF).arg(sumB)
                 .arg(sumF == sumB ? QStringLiteral("YES") : QStringLiteral("NO"))
          << QStringLiteral("     deep copy then move: %1 nodes, source emptied: %2, popFront gave %3")
                 .arg(moved.size()).arg(copy.isEmpty() ? QStringLiteral("YES") : QStringLiteral("NO")).arg(first);

    bool pass = balanced && sorted && sumF == sumB && copy.isEmpty();
    lines.prepend(pass ? QStringLiteral("SELF-TEST PASSED") : QStringLiteral("SELF-TEST FAILED"));
    treePreview_->setPlainText(lines.join(QLatin1Char('\n')));
    lookupResult_->setText(pass ? QStringLiteral("Self-test passed. Details on the right.")
                                : QStringLiteral("Self-test FAILED. Details on the right."));
}

void MainWindow::refreshTreePreview() {
    if (!treePreview_) return;
    const bool bySize = indexChoice_->currentIndex() == 0;
    const auto& ti = sim_.timeIndex();
    const auto& si = sim_.sizeIndex();
    treeStats_->setText(QStringLiteral(
        "<b>Timestamp tree</b>: %1 nodes, height %2, balanced %3, rotations %4 (LL %5, RR %6, LR %7, RL %8)<br>"
        "<b>Size tree</b>: %9 keys for %10 packets, height %11, balanced %12, rotations %13 (LL %14, RR %15, LR %16, RL %17)")
        .arg(ti.nodeCount()).arg(ti.getHeight()).arg(ti.isBalanced() ? QStringLiteral("yes") : QStringLiteral("NO"))
        .arg(ti.rotationCount()).arg(ti.llCases()).arg(ti.rrCases()).arg(ti.lrCases()).arg(ti.rlCases())
        .arg(si.nodeCount()).arg(si.size()).arg(si.getHeight()).arg(si.isBalanced() ? QStringLiteral("yes") : QStringLiteral("NO"))
        .arg(si.rotationCount()).arg(si.llCases()).arg(si.rrCases()).arg(si.lrCases()).arg(si.rlCases()));

    QStringList lines;
    if (bySize) {
        si.visitTop(5, [&lines](int key, int depth, int bf, std::size_t count) {
            lines << QString(depth * 6, QLatin1Char(' ')) + QStringLiteral("%1B  bf=%2  x%3").arg(key).arg(bf).arg(count);
        });
    } else {
        const qint64 start = sim_.startUs();
        ti.visitTop(5, [&lines, start](qint64 key, int depth, int bf, std::size_t) {
            lines << QString(depth * 6, QLatin1Char(' '))
                         + QStringLiteral("%1ms  bf=%2").arg((key - start) / 1000.0, 0, 'f', 2).arg(bf);
        });
    }
    treePreview_->setPlainText(lines.isEmpty() ? QStringLiteral("(empty tree)") : lines.join(QLatin1Char('\n')));
}

// ---------- tab: dashboard ----------

QFrame* MainWindow::makeMetricCard(const QString& label, QLabel** valueOut) {
    auto* card = new QFrame;
    card->setObjectName(QStringLiteral("metricCard"));
    auto* v = new QVBoxLayout(card);
    v->setContentsMargins(12, 8, 12, 8);
    auto* value = new QLabel(QStringLiteral("0"));
    value->setObjectName(QStringLiteral("metricValue"));
    auto* name = new QLabel(label);
    name->setObjectName(QStringLiteral("metricLabel"));
    v->addWidget(value);
    v->addWidget(name);
    *valueOut = value;
    return card;
}

QWidget* MainWindow::buildDashboardTab() {
    auto* page = new QWidget;
    auto* lay = new QVBoxLayout(page);

    // header row
    auto* head = new QHBoxLayout;
    auto* title = new QLabel(QStringLiteral("PacketPulse Dashboard"));
    title->setObjectName(QStringLiteral("titleLabel"));
    head->addWidget(title);
    head->addStretch();
    topologySource_ = hint(QString());
    topologySource_->setWordWrap(false);
    head->addWidget(topologySource_);
    dbIndicator_ = new QLabel;
    dbIndicator_->setObjectName(QStringLiteral("dbIndicator"));
    head->addWidget(dbIndicator_);
    connectBtn_ = new QPushButton(QStringLiteral("Connect DB"));
    connect(connectBtn_, &QPushButton::clicked, this, &MainWindow::openConnectionDialog);
    head->addWidget(connectBtn_);
    lay->addLayout(head);

    // simulation controls
    auto* ctrl = new QGroupBox(QStringLiteral("Simulation"));
    auto* cg = new QGridLayout(ctrl);
    sessionName_ = new QLineEdit;
    sessionName_->setPlaceholderText(QStringLiteral("auto: <scenario> run <date time>"));
    sessionName_->setMaxLength(120);
    scenarioBox_ = new QComboBox;
    scenarioBox_->addItems(TrafficSimulator::scenarioNames());
    packetCount_ = new QSpinBox;
    packetCount_->setRange(10, 50000);
    packetCount_->setValue(config_.defaultPacketCount);
    analystBox_ = new QComboBox;
    analystBox_->addItem(QStringLiteral("(none)"), -1);

    simulateBtn_ = new QPushButton(QStringLiteral("SIMULATE"));
    simulateBtn_->setObjectName(QStringLiteral("simulateButton"));
    simulateBtn_->setCursor(Qt::PointingHandCursor);
    connect(simulateBtn_, &QPushButton::clicked, this, &MainWindow::startSimulation);
    stopBtn_ = new QPushButton(QStringLiteral("Stop"));
    stopBtn_->setEnabled(false);
    connect(stopBtn_, &QPushButton::clicked, this, [this]() { finishSimulation(true); });
    saveBtn_ = new QPushButton(QStringLiteral("Save Session to DB"));
    saveBtn_->setEnabled(false);
    connect(saveBtn_, &QPushButton::clicked, this, &MainWindow::saveSession);

    cg->addWidget(new QLabel(QStringLiteral("Session name")), 0, 0);
    cg->addWidget(sessionName_, 0, 1);
    cg->addWidget(new QLabel(QStringLiteral("Scenario")), 0, 2);
    cg->addWidget(scenarioBox_, 0, 3);
    cg->addWidget(new QLabel(QStringLiteral("Packets")), 1, 0);
    cg->addWidget(packetCount_, 1, 1);
    cg->addWidget(new QLabel(QStringLiteral("Analyst")), 1, 2);
    cg->addWidget(analystBox_, 1, 3);
    cg->addWidget(simulateBtn_, 0, 4, 2, 1);
    auto* side = new QVBoxLayout;
    side->addWidget(stopBtn_);
    side->addWidget(saveBtn_);
    cg->addLayout(side, 0, 5, 2, 1);
    cg->setColumnStretch(1, 2);
    cg->setColumnStretch(3, 1);
    progress_ = new QProgressBar;
    progress_->setRange(0, 100);
    progress_->setValue(0);
    cg->addWidget(progress_, 2, 0, 1, 6);
    lay->addWidget(ctrl);

    // metric cards
    auto* cards = new QGridLayout;
    cards->addWidget(makeMetricCard(QStringLiteral("Total Packets"), &mTotal_), 0, 0);
    cards->addWidget(makeMetricCard(QStringLiteral("TCP"), &mTcp_), 0, 1);
    cards->addWidget(makeMetricCard(QStringLiteral("UDP"), &mUdp_), 0, 2);
    cards->addWidget(makeMetricCard(QStringLiteral("ICMP"), &mIcmp_), 0, 3);
    cards->addWidget(makeMetricCard(QStringLiteral("Dropped"), &mDropped_), 0, 4);
    cards->addWidget(makeMetricCard(QStringLiteral("Alerts Triggered"), &mAlerts_), 1, 0);
    cards->addWidget(makeMetricCard(QStringLiteral("AVL Height (time / size)"), &mHeight_), 1, 1);
    cards->addWidget(makeMetricCard(QStringLiteral("AVL Rotations (time / size)"), &mRotations_), 1, 2);
    cards->addWidget(makeMetricCard(QStringLiteral("AVL Balanced?"), &mBalanced_), 1, 3);
    rotationDetail_ = hint(QString());
    auto* detailCard = new QFrame;
    detailCard->setObjectName(QStringLiteral("metricCard"));
    auto* dl = new QVBoxLayout(detailCard);
    dl->addWidget(rotationDetail_);
    cards->addWidget(detailCard, 1, 4);
    lay->addLayout(cards);

    // feed and alert log
    auto* split = new QSplitter(Qt::Horizontal);
    auto* feedBox = new QGroupBox(QStringLiteral("Live packet feed (DoublyLinkedList capture buffer)"));
    auto* fl = new QVBoxLayout(feedBox);
    feedTable_ = makeTable({QStringLiteral("#"), QStringLiteral("t (ms)"), QStringLiteral("Proto"),
                            QStringLiteral("Source"), QStringLiteral("Destination"), QStringLiteral("Size"),
                            QStringLiteral("TTL"), QStringLiteral("Latency"), QStringLiteral("Status"),
                            QStringLiteral("Info")});
    feedTable_->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    feedTable_->horizontalHeader()->setStretchLastSection(true);
    fl->addWidget(feedTable_);
    split->addWidget(feedBox);

    auto* alertBox = new QGroupBox(QStringLiteral("Rule engine alerts"));
    auto* al = new QVBoxLayout(alertBox);
    alertLog_ = new QPlainTextEdit;
    alertLog_->setReadOnly(true);
    alertLog_->setMaximumBlockCount(500);
    al->addWidget(alertLog_);
    split->addWidget(alertBox);
    split->setStretchFactor(0, 3);
    split->setStretchFactor(1, 1);
    lay->addWidget(split, 1);
    return page;
}

void MainWindow::resetMetrics() {
    for (QLabel* l : {mTotal_, mTcp_, mUdp_, mIcmp_, mDropped_, mAlerts_}) l->setText(QStringLiteral("0"));
    mHeight_->setText(QStringLiteral("0 / 0"));
    mRotations_->setText(QStringLiteral("0 / 0"));
    mBalanced_->setText(QStringLiteral("-"));
    rotationDetail_->setText(QStringLiteral("Rotation cases appear here while packets stream in."));
}

void MainWindow::updateMetrics() {
    const auto& ti = sim_.timeIndex();
    const auto& si = sim_.sizeIndex();
    mTotal_->setText(QString::number(sim_.buffer().size()));
    mTcp_->setText(QString::number(sim_.tcpCount()));
    mUdp_->setText(QString::number(sim_.udpCount()));
    mIcmp_->setText(QString::number(sim_.icmpCount()));
    mDropped_->setText(QString::number(sim_.droppedCount()));
    mAlerts_->setText(QString::number(rules_.alertCount()));
    mHeight_->setText(QStringLiteral("%1 / %2").arg(ti.getHeight()).arg(si.getHeight()));
    mRotations_->setText(QStringLiteral("%1 / %2").arg(ti.rotationCount()).arg(si.rotationCount()));
    mBalanced_->setText(ti.isBalanced() && si.isBalanced() ? QStringLiteral("Yes") : QStringLiteral("No"));
    rotationDetail_->setText(QStringLiteral("Time tree: RR %1 LL %2 LR %3 RL %4\nSize tree: RR %5 LL %6 LR %7 RL %8")
                                 .arg(ti.rrCases()).arg(ti.llCases()).arg(ti.lrCases()).arg(ti.rlCases())
                                 .arg(si.rrCases()).arg(si.llCases()).arg(si.lrCases()).arg(si.rlCases()));
    sbBuffer_->setText(QStringLiteral("Buffer: %1 packets").arg(sim_.buffer().size()));
    if (sim_.target() > 0) progress_->setValue(100 * sim_.generated() / sim_.target());
}

void MainWindow::startSimulation() {
    if (simTimer_->isActive()) return;
    if (!sim_.buffer().isEmpty() && !sessionSaved_ && db_.isConnected()) {
        auto ans = QMessageBox::question(this, QStringLiteral("Discard last run?"),
                                         QStringLiteral("The previous simulation was not saved. Start a new one anyway?"));
        if (ans != QMessageBox::Yes) return;
    }
    syncConfigFromUi();

    // fresh topology and rules
    QVector<AlertRule> ruleList;
    if (db_.isConnected()) {
        interfaces_ = db_.loadInterfaces();
        ruleList = db_.loadAlertRules();
        usingDemoTopology_ = false;
    } else {
        interfaces_ = TrafficSimulator::demoInterfaces();
        ruleList = RuleEngine::defaultRules();
        usingDemoTopology_ = true;
    }
    rules_.setRules(ruleList);
    rules_.reset();

    runScenario_ = scenarioBox_->currentText();
    runAnalystId_ = analystBox_->currentData().toInt();
    const qint64 nowUs = QDateTime::currentMSecsSinceEpoch() * 1000;
    runSessionName_ = sessionName_->text().trimmed();
    if (runSessionName_.isEmpty()) {
        runSessionName_ = QStringLiteral("%1 run %2").arg(runScenario_,
                                                          QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")));
    }

    QString err;
    if (!sim_.begin(runScenario_, packetCount_->value(), config_, interfaces_, nowUs, &err)) {
        QMessageBox::warning(this, QStringLiteral("Cannot simulate"), err);
        return;
    }

    sessionSaved_ = false;
    feedTable_->setRowCount(0);
    alertLog_->clear();
    resetMetrics();
    progress_->setValue(0);
    perTick_ = qMax(1, packetCount_->value() / 120);  // about 4 seconds
    simulateBtn_->setEnabled(false);
    stopBtn_->setEnabled(true);
    saveBtn_->setEnabled(false);
    refreshTopology();
    alertLog_->appendPlainText(QStringLiteral("%1 rules loaded from %2. Scenario %3, %4 packets, seed %5.")
                                   .arg(rules_.ruleCount())
                                   .arg(usingDemoTopology_ ? QStringLiteral("built-in defaults") : QStringLiteral("MySQL"))
                                   .arg(runScenario_).arg(packetCount_->value())
                                   .arg(config_.repeatable ? QString::number(config_.seed) : QStringLiteral("random")));
    simTimer_->start();
    status(QStringLiteral("Simulating %1...").arg(runScenario_));
}

void MainWindow::simulationTick() {
    feedTable_->setUpdatesEnabled(false);
    for (int i = 0; i < perTick_; ++i) {
        Packet* p = sim_.generateNext();
        if (p == nullptr) {
            feedTable_->setUpdatesEnabled(true);
            finishSimulation(false);
            return;
        }
        int before = rules_.alertCount();
        int made = rules_.evaluate(p);
        if (made > 0) {
            // print only the new alerts
            int idx = 0;
            for (auto* n = rules_.alerts().head(); n != nullptr; n = n->next, ++idx) {
                if (idx < before) continue;
                alertLog_->appendPlainText(QStringLiteral("[%1] %2 @ %3 ms: %4")
                                               .arg(n->data.severity, n->data.ruleName, offsetText(p->timestampUs), n->data.details));
            }
        }
        appendFeedRow(*p);
    }
    feedTable_->setUpdatesEnabled(true);
    feedTable_->scrollToBottom();
    updateMetrics();
}

void MainWindow::appendFeedRow(const Packet& p) {
    int row = feedTable_->rowCount();
    feedTable_->insertRow(row);
    QString sp = p.srcPort() >= 0 ? QStringLiteral(":%1").arg(p.srcPort()) : QString();
    QString dp = p.dstPort() >= 0 ? QStringLiteral(":%1").arg(p.dstPort()) : QString();
    feedTable_->setItem(row, 0, numCell(p.localId));
    feedTable_->setItem(row, 1, cell(offsetText(p.timestampUs)));
    feedTable_->setItem(row, 2, cell(protocolToString(p.protocol)));
    feedTable_->setItem(row, 3, cell(p.srcIp + sp));
    feedTable_->setItem(row, 4, cell(p.dstIp + dp));
    feedTable_->setItem(row, 5, numCell(p.sizeBytes));
    feedTable_->setItem(row, 6, numCell(p.ttl));
    feedTable_->setItem(row, 7, cell(QString::number(p.latencyMs, 'f', 3)));
    feedTable_->setItem(row, 8, cell(statusToString(p.status)));
    feedTable_->setItem(row, 9, cell(packetInfo(p)));

    QColor tint;
    if (p.alertCount > 0) tint = QColor(220, 60, 50, 90);
    else if (p.status == PacketStatus::Dropped) tint = QColor(130, 130, 130, 70);
    else if (p.attackTraffic) tint = QColor(230, 160, 30, 60);
    if (tint.isValid()) {
        for (int c = 0; c < feedTable_->columnCount(); ++c) feedTable_->item(row, c)->setBackground(tint);
    }
    while (feedTable_->rowCount() > kFeedLimit) feedTable_->removeRow(0);
}

void MainWindow::finishSimulation(bool aborted) {
    simTimer_->stop();
    simulateBtn_->setEnabled(true);
    stopBtn_->setEnabled(false);
    updateMetrics();
    updateInspectorMode();
    saveBtn_->setEnabled(!aborted && !sim_.buffer().isEmpty());
    if (aborted) {
        alertLog_->appendPlainText(QStringLiteral("Stopped by user after %1 packets. Aborted runs are not saved.")
                                       .arg(sim_.buffer().size()));
        status(QStringLiteral("Simulation stopped."));
    } else {
        progress_->setValue(100);
        alertLog_->appendPlainText(QStringLiteral("Done: %1 packets, %2 alerts, time tree height %3 after %4 rotations.")
                                       .arg(sim_.buffer().size()).arg(rules_.alertCount())
                                       .arg(sim_.timeIndex().getHeight()).arg(sim_.timeIndex().rotationCount()));
        status(QStringLiteral("Simulation complete. %1").arg(db_.isConnected() ? QStringLiteral("Click 'Save Session to DB' to store it.")
                                                                               : QStringLiteral("Connect to MySQL to save it.")));
    }
    if (!db_.isConnected()) refreshAlerts();
}

void MainWindow::saveSession() {
    if (!requireDb(QStringLiteral("save the session"))) return;
    if (sessionSaved_) {
        QMessageBox::information(this, QStringLiteral("Save Session"), QStringLiteral("This run is already saved."));
        return;
    }
    if (usingDemoTopology_) {
        auto ans = QMessageBox::question(this, QStringLiteral("Offline run"),
            QStringLiteral("This run used the built-in demo topology because MySQL was offline when it started. "
                           "It will only save if the seed interfaces (IDs 1-15) and rules (1-7) exist in the database.\n\nTry anyway?"));
        if (ans != QMessageBox::Yes) return;
    }
    QApplication::setOverrideCursor(Qt::WaitCursor);
    QElapsedTimer t;
    t.start();
    QString err;
    int id = db_.saveSimulation(runSessionName_, runScenario_, runAnalystId_, sim_.startUs(), sim_.lastUs(), sim_,
                                rules_.alerts(), &err);
    QApplication::restoreOverrideCursor();
    if (id < 0) {
        QMessageBox::critical(this, QStringLiteral("Save failed"), err + QStringLiteral("\n\nNothing was written (transaction rolled back)."));
        updateDbIndicator();
        return;
    }
    sessionSaved_ = true;
    saveBtn_->setEnabled(false);
    alertLog_->appendPlainText(QStringLiteral("Saved as session #%1 in %2 ms (one transaction: session, devices, %3 packets + headers, %4 alerts).")
                                   .arg(id).arg(t.elapsed()).arg(sim_.buffer().size()).arg(rules_.alertCount()));
    status(QStringLiteral("Session #%1 saved.").arg(id));
    refreshCombos();
    refreshAlerts();
    refreshReports();
}

// ---------- tab: alerts ----------

QWidget* MainWindow::buildAlertsTab() {
    auto* page = new QWidget;
    auto* lay = new QVBoxLayout(page);
    auto* split = new QSplitter(Qt::Vertical);

    auto* top = new QGroupBox(QStringLiteral("Alerts"));
    auto* tl = new QVBoxLayout(top);
    auto* bar = new QHBoxLayout;
    alertFilter_ = new QComboBox;
    alertFilter_->addItems({QStringLiteral("All alerts"), QStringLiteral("Unacknowledged only")});
    connect(alertFilter_, &QComboBox::currentIndexChanged, this, &MainWindow::refreshAlerts);
    auto* refresh = new QPushButton(QStringLiteral("Refresh"));
    connect(refresh, &QPushButton::clicked, this, &MainWindow::refreshAlerts);
    auto* ack = new QPushButton(QStringLiteral("Acknowledge Alert"));
    connect(ack, &QPushButton::clicked, this, &MainWindow::acknowledgeSelected);
    bar->addWidget(alertFilter_);
    bar->addWidget(refresh);
    bar->addStretch();
    bar->addWidget(ack);
    tl->addLayout(bar);
    alertTable_ = makeTable({});
    tl->addWidget(alertTable_);
    split->addWidget(top);

    auto* bottom = new QWidget;
    auto* bl = new QHBoxLayout(bottom);
    bl->setContentsMargins(0, 0, 0, 0);
    auto* form = new QGroupBox(QStringLiteral("New Incident Report"));
    auto* f = new QFormLayout(form);
    reportSession_ = new QComboBox;
    reportAnalyst_ = new QComboBox;
    reportTitle_ = new QLineEdit;
    reportTitle_->setMaxLength(150);
    reportSummary_ = new QTextEdit;
    reportSummary_->setAcceptRichText(false);
    reportSummary_->setMaximumHeight(80);
    reportRecommendation_ = new QTextEdit;
    reportRecommendation_->setAcceptRichText(false);
    reportRecommendation_->setMaximumHeight(80);
    reportStatus_ = new QComboBox;
    reportStatus_->addItems({QStringLiteral("Open"), QStringLiteral("Investigating"), QStringLiteral("Resolved"),
                             QStringLiteral("Closed")});
    auto* create = new QPushButton(QStringLiteral("Create Incident Report"));
    connect(create, &QPushButton::clicked, this, &MainWindow::createReport);
    f->addRow(QStringLiteral("Session"), reportSession_);
    f->addRow(QStringLiteral("Analyst"), reportAnalyst_);
    f->addRow(QStringLiteral("Title"), reportTitle_);
    f->addRow(QStringLiteral("Summary"), reportSummary_);
    f->addRow(QStringLiteral("Recommendation"), reportRecommendation_);
    f->addRow(QStringLiteral("Status"), reportStatus_);
    f->addRow(create);
    bl->addWidget(form, 2);

    auto* list = new QGroupBox(QStringLiteral("Incident Reports"));
    auto* ll = new QVBoxLayout(list);
    reportTable_ = makeTable({});
    ll->addWidget(reportTable_);
    bl->addWidget(list, 3);
    split->addWidget(bottom);
    split->setStretchFactor(0, 3);
    split->setStretchFactor(1, 2);
    lay->addWidget(split);
    return page;
}

void MainWindow::colorSeverity(QTableWidget* table, int column) {
    if (column < 0) return;
    for (int r = 0; r < table->rowCount(); ++r) {
        QTableWidgetItem* it = table->item(r, column);
        if (!it) continue;
        const QString s = it->text();
        QColor bg, fg(Qt::white);
        if (s == QLatin1String("Low")) bg = QColor(0x3c, 0x8d, 0x5a);
        else if (s == QLatin1String("Medium")) { bg = QColor(0xd9, 0xa2, 0x1b); fg = QColor(0x1e, 0x1e, 0x1e); }
        else if (s == QLatin1String("High")) bg = QColor(0xe0, 0x69, 0x2b);
        else if (s == QLatin1String("Critical")) bg = QColor(0xc0, 0x39, 0x2b);
        else continue;
        it->setBackground(bg);
        it->setForeground(fg);
        it->setTextAlignment(Qt::AlignCenter);
        QFont f = it->font();
        f.setBold(true);
        it->setFont(f);
    }
}

void MainWindow::refreshAlerts() {
    if (db_.isConnected()) {
        QueryResult r = db_.loadAlerts(alertFilter_->currentIndex() == 1);
        if (!r.ok) {
            status(QStringLiteral("Could not load alerts: %1").arg(r.error));
            return;
        }
        fillTable(alertTable_, r);
        colorSeverity(alertTable_, r.headers.indexOf(QStringLiteral("Severity")));
        return;
    }
    // offline: show alerts from memory
    QueryResult r;
    r.ok = true;
    r.headers = QStringList{QStringLiteral("Alert"), QStringLiteral("Session"), QStringLiteral("Rule"),
                            QStringLiteral("Severity"), QStringLiteral("Packet #"), QStringLiteral("Details"),
                            QStringLiteral("t (ms)")};
    for (auto* n = rules_.alerts().head(); n != nullptr; n = n->next) {
        const Alert& a = n->data;
        r.rows.push_back({QString::number(a.localId), QStringLiteral("(unsaved)"), a.ruleName, a.severity,
                          QString::number(a.packetLocalId), a.details, offsetText(a.triggeredAtUs)});
    }
    fillTable(alertTable_, r);
    colorSeverity(alertTable_, 3);
}

void MainWindow::acknowledgeSelected() {
    if (!requireDb(QStringLiteral("acknowledge alerts"))) return;
    const auto rows = alertTable_->selectionModel() ? alertTable_->selectionModel()->selectedRows() : QModelIndexList();
    if (rows.isEmpty()) {
        QMessageBox::information(this, QStringLiteral("Acknowledge Alert"), QStringLiteral("Select one or more alerts first."));
        return;
    }
    int done = 0;
    QStringList errors;
    for (const QModelIndex& idx : rows) {
        QTableWidgetItem* it = alertTable_->item(idx.row(), 0);
        if (!it) continue;
        QString err;
        if (db_.acknowledgeAlert(it->data(Qt::DisplayRole).toLongLong(), &err)) ++done;
        else errors << err;
    }
    refreshAlerts();
    if (!errors.isEmpty()) QMessageBox::warning(this, QStringLiteral("Acknowledge Alert"), errors.join(QLatin1Char('\n')));
    status(QStringLiteral("%1 alert(s) acknowledged.").arg(done));
}

void MainWindow::createReport() {
    if (!requireDb(QStringLiteral("create an incident report"))) return;
    if (reportSession_->count() == 0) {
        QMessageBox::warning(this, QStringLiteral("Incident Report"), QStringLiteral("There are no saved sessions yet."));
        return;
    }
    const QString title = reportTitle_->text().trimmed();
    const QString summary = reportSummary_->toPlainText().trimmed();
    const QString rec = reportRecommendation_->toPlainText().trimmed();
    if (title.isEmpty() || summary.isEmpty() || rec.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("Incident Report"), QStringLiteral("Title, summary and recommendation are all required."));
        return;
    }
    QString err;
    if (!db_.createIncidentReport(reportSession_->currentData().toInt(), reportAnalyst_->currentData().toInt(), title,
                                  summary, rec, reportStatus_->currentText(), &err)) {
        QMessageBox::warning(this, QStringLiteral("Incident Report failed"), err);
        return;
    }
    reportTitle_->clear();
    reportSummary_->clear();
    reportRecommendation_->clear();
    refreshReports();
    status(QStringLiteral("Incident report created."));
}

void MainWindow::refreshReports() {
    if (!db_.isConnected()) {
        reportTable_->setRowCount(0);
        return;
    }
    QueryResult r = db_.loadIncidentReports();
    if (r.ok) fillTable(reportTable_, r);
}

void MainWindow::refreshCombos() {
    analysts_ = db_.isConnected() ? db_.loadAnalysts() : QVector<Analyst>();
    sessions_ = db_.isConnected() ? db_.loadSessions() : QVector<SessionInfo>();

    const int keepAnalyst = analystBox_->currentData().toInt();
    analystBox_->clear();
    analystBox_->addItem(QStringLiteral("(none)"), -1);
    reportAnalyst_->clear();
    reportAnalyst_->addItem(QStringLiteral("(unassigned)"), -1);
    for (const Analyst& a : analysts_) {
        analystBox_->addItem(QStringLiteral("%1 - %2").arg(a.fullName, a.role), a.id);
        reportAnalyst_->addItem(QStringLiteral("%1 - %2").arg(a.fullName, a.role), a.id);
    }
    int idx = analystBox_->findData(keepAnalyst);
    analystBox_->setCurrentIndex(idx >= 0 ? idx : 0);

    reportSession_->clear();
    for (const SessionInfo& s : sessions_) {
        reportSession_->addItem(QStringLiteral("#%1 %2 (%3)").arg(s.id).arg(s.name, s.scenario), s.id);
    }
}

// ---------- tab: audit ----------

QWidget* MainWindow::buildAuditTab() {
    auto* page = new QWidget;
    auto* lay = new QVBoxLayout(page);
    auto* bar = new QHBoxLayout;
    auditBox_ = new QComboBox;
    const QVector<AuditQuery> qs = DatabaseManager::auditQueries();
    for (const AuditQuery& q : qs) {
        auditBox_->addItem(QStringLiteral("Q%1. %2").arg(q.number, 2, 10, QLatin1Char('0')).arg(q.title));
    }
    connect(auditBox_, &QComboBox::currentIndexChanged, this, &MainWindow::auditSelectionChanged);
    auto* run = new QPushButton(QStringLiteral("Run Query"));
    connect(run, &QPushButton::clicked, this, &MainWindow::runAuditQuery);
    bar->addWidget(new QLabel(QStringLiteral("Audit query")));
    bar->addWidget(auditBox_, 1);
    bar->addWidget(run);
    lay->addLayout(bar);

    auditQuestion_ = new QLabel;
    auditQuestion_->setObjectName(QStringLiteral("titleLabel"));
    auditQuestion_->setStyleSheet(QStringLiteral("font-size: 14px;"));
    auditQuestion_->setWordWrap(true);
    lay->addWidget(auditQuestion_);

    auto* split = new QSplitter(Qt::Vertical);
    auditSql_ = new QTextEdit;
    auditSql_->setReadOnly(true);
    auditSql_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    auditSql_->setLineWrapMode(QTextEdit::NoWrap);
    split->addWidget(auditSql_);
    auditTable_ = makeTable({});
    split->addWidget(auditTable_);
    split->setStretchFactor(0, 2);
    split->setStretchFactor(1, 3);
    lay->addWidget(split, 1);

    auditInfo_ = hint(qs.isEmpty() ? QStringLiteral("Could not load 03_queries.sql from resources.")
                                   : QStringLiteral("%1 queries loaded from 03_queries.sql.").arg(qs.size()));
    lay->addWidget(auditInfo_);
    auditSelectionChanged();
    return page;
}

void MainWindow::auditSelectionChanged() {
    const QVector<AuditQuery> qs = DatabaseManager::auditQueries();
    int i = auditBox_->currentIndex();
    if (i < 0 || i >= qs.size()) return;
    auditQuestion_->setText(qs[i].question);
    auditSql_->setPlainText(qs[i].sql + QLatin1Char(';'));
}

void MainWindow::runAuditQuery() {
    if (!requireDb(QStringLiteral("run audit queries"))) return;
    QApplication::setOverrideCursor(Qt::WaitCursor);
    QueryResult r = db_.runAuditQuery(auditBox_->currentIndex());
    QApplication::restoreOverrideCursor();
    if (!r.ok) {
        auditTable_->setRowCount(0);
        QMessageBox::warning(this, QStringLiteral("Query failed"), r.error);
        return;
    }
    fillTable(auditTable_, r);
    colorSeverity(auditTable_, r.headers.indexOf(QStringLiteral("severity")));
    auditInfo_->setText(QStringLiteral("%1 row(s), %2 column(s) in %3 ms.").arg(r.rows.size()).arg(r.headers.size()).arg(r.elapsedMs));
}

// ---------- tab: settings ----------

QWidget* MainWindow::buildSettingsTab() {
    auto* scroll = new QScrollArea;
    scroll->setWidgetResizable(true);
    auto* page = new QWidget;
    auto* lay = new QVBoxLayout(page);

    auto* look = new QGroupBox(QStringLiteral("Appearance"));
    auto* lf = new QFormLayout(look);
    themeBox_ = new QComboBox;
    themeBox_->addItem(QStringLiteral("Light Mode  (#f0efe0 / #83d7ea / #4688bd / #304b8e)"));
    themeBox_->addItem(QStringLiteral("Dark Mode  (#0a0c09 / #1b1f1a / #2d3f0e / #8cb31d)"));
    connect(themeBox_, &QComboBox::currentIndexChanged, this, [this](int i) {
        applyTheme(i == 1 ? ThemeManager::Theme::Dark : ThemeManager::Theme::Light);
    });
    lf->addRow(QStringLiteral("Theme"), themeBox_);
    lf->addRow(QStringLiteral("Font"), hint(theme_->satoshiLoaded()
        ? QStringLiteral("Satoshi loaded (%1)").arg(theme_->fontFamily())
        : QStringLiteral("Satoshi not found, using %1. Drop Satoshi .ttf files in a 'fonts' folder next to the exe.")
              .arg(theme_->fontFamily())));
    lay->addWidget(look);

    auto* simBox = new QGroupBox(QStringLiteral("Simulation Parameters"));
    auto* sf = new QFormLayout(simBox);
    auto pair = [this](QSlider*& slider, QSpinBox*& spin, int max) {
        auto* row = new QWidget;
        auto* h = new QHBoxLayout(row);
        h->setContentsMargins(0, 0, 0, 0);
        slider = new QSlider(Qt::Horizontal);
        slider->setRange(0, max);
        spin = new QSpinBox;
        spin->setRange(0, max);
        spin->setSuffix(QStringLiteral(" %"));
        connect(slider, &QSlider::valueChanged, spin, &QSpinBox::setValue);
        connect(spin, &QSpinBox::valueChanged, slider, &QSlider::setValue);
        connect(spin, &QSpinBox::valueChanged, this, &MainWindow::syncConfigFromUi);
        h->addWidget(slider, 1);
        h->addWidget(spin);
        return row;
    };
    sf->addRow(QStringLiteral("Unsafe / malicious packets"), pair(unsafeSlider_, unsafeSpin_, 100));
    sf->addRow(QStringLiteral("Packet drop probability"), pair(dropSlider_, dropSpin_, 100));
    sf->addRow(QStringLiteral("Oversized packet chance"), pair(oversizeSlider_, oversizeSpin_, 100));

    auto* latRow = new QWidget;
    auto* lh = new QHBoxLayout(latRow);
    lh->setContentsMargins(0, 0, 0, 0);
    latMin_ = new QDoubleSpinBox;
    latMax_ = new QDoubleSpinBox;
    for (QDoubleSpinBox* b : {latMin_, latMax_}) {
        b->setRange(0, 5000);
        b->setDecimals(3);
        b->setSuffix(QStringLiteral(" ms"));
        connect(b, &QDoubleSpinBox::valueChanged, this, &MainWindow::syncConfigFromUi);
    }
    lh->addWidget(latMin_);
    lh->addWidget(new QLabel(QStringLiteral("to")));
    lh->addWidget(latMax_);
    lh->addStretch();
    sf->addRow(QStringLiteral("Latency range"), latRow);

    defaultCount_ = new QSpinBox;
    defaultCount_->setRange(10, 50000);
    connect(defaultCount_, &QSpinBox::valueChanged, this, [this](int v) {
        packetCount_->setValue(v);
        syncConfigFromUi();
    });
    sf->addRow(QStringLiteral("Default packet count"), defaultCount_);

    auto* seedRow = new QWidget;
    auto* sh = new QHBoxLayout(seedRow);
    sh->setContentsMargins(0, 0, 0, 0);
    repeatable_ = new QCheckBox(QStringLiteral("Repeatable runs, seed:"));
    seedSpin_ = new QSpinBox;
    seedSpin_->setRange(0, 999999);
    connect(repeatable_, &QCheckBox::toggled, seedSpin_, &QWidget::setEnabled);
    connect(repeatable_, &QCheckBox::toggled, this, &MainWindow::syncConfigFromUi);
    connect(seedSpin_, &QSpinBox::valueChanged, this, &MainWindow::syncConfigFromUi);
    sh->addWidget(repeatable_);
    sh->addWidget(seedSpin_);
    sh->addStretch();
    sf->addRow(QStringLiteral("Randomness"), seedRow);

    auto* resetBtn = new QPushButton(QStringLiteral("Reset to defaults"));
    connect(resetBtn, &QPushButton::clicked, this, &MainWindow::resetSimulationDefaults);
    sf->addRow(resetBtn);
    sf->addRow(hint(QStringLiteral("Unsafe packets are SYNs to ports 22/23/3389. Burst_DDoS adds +15% drops, Packet_Drop "
                                   "uses at least 25%. Changes apply to the next simulation.")));
    lay->addWidget(simBox);

    auto* dbBox = new QGroupBox(QStringLiteral("Database"));
    auto* df = new QFormLayout(dbBox);
    connInfo_ = hint(QString());
    auto* connectBtn = new QPushButton(QStringLiteral("Connection settings..."));
    connect(connectBtn, &QPushButton::clicked, this, &MainWindow::openConnectionDialog);
    auto* discBtn = new QPushButton(QStringLiteral("Disconnect"));
    connect(discBtn, &QPushButton::clicked, this, &MainWindow::disconnectDatabase);
    auto* btnRow = new QHBoxLayout;
    btnRow->addWidget(connectBtn);
    btnRow->addWidget(discBtn);
    btnRow->addStretch();
    df->addRow(QStringLiteral("Status"), connInfo_);
    df->addRow(QStringLiteral("Config file"), hint(DatabaseManager::configPath()));
    df->addRow(QStringLiteral("Drivers"), hint(DatabaseManager::availableDrivers().join(QStringLiteral(", "))));
    df->addRow(btnRow);
    lay->addWidget(dbBox);
    lay->addStretch();

    scroll->setWidget(page);
    return scroll;
}

void MainWindow::syncConfigFromUi() {
    if (!unsafeSpin_ || !dropSpin_ || !oversizeSpin_ || !seedSpin_ || !latMin_ || !latMax_ || !defaultCount_ || !repeatable_) return;
    config_.unsafePacketPercent = unsafeSpin_->value();
    config_.dropPercent = dropSpin_->value();
    config_.oversizedPercent = oversizeSpin_->value();
    config_.minLatencyMs = latMin_->value();
    config_.maxLatencyMs = qMax(latMin_->value(), latMax_->value());
    config_.defaultPacketCount = defaultCount_->value();
    config_.repeatable = repeatable_->isChecked();
    config_.seed = static_cast<unsigned int>(seedSpin_->value());
}

void MainWindow::resetSimulationDefaults() {
    SimulationConfig d;
    unsafeSpin_->setValue(d.unsafePacketPercent);
    dropSpin_->setValue(d.dropPercent);
    oversizeSpin_->setValue(d.oversizedPercent);
    latMin_->setValue(d.minLatencyMs);
    latMax_->setValue(d.maxLatencyMs);
    defaultCount_->setValue(d.defaultPacketCount);
    repeatable_->setChecked(d.repeatable);
    seedSpin_->setValue(static_cast<int>(d.seed));
    syncConfigFromUi();
}

void MainWindow::applyTheme(ThemeManager::Theme t) {
    if (!theme_->apply(t)) {
        QMessageBox::warning(this, QStringLiteral("Theme"), QStringLiteral("Could not load the stylesheet from resources."));
        return;
    }
    // re-polish dynamic property widgets
    dbIndicator_->style()->unpolish(dbIndicator_);
    dbIndicator_->style()->polish(dbIndicator_);
    status(QStringLiteral("%1 mode applied.").arg(ThemeManager::themeName(t)));
}

void MainWindow::loadUiSettings() {
    QSettings ini(DatabaseManager::configPath(), QSettings::IniFormat);
    SimulationConfig d;
    ini.beginGroup(QStringLiteral("simulation"));
    const int unsafe = ini.value(QStringLiteral("unsafe_percent"), d.unsafePacketPercent).toInt();
    const int drop = ini.value(QStringLiteral("drop_percent"), d.dropPercent).toInt();
    const int over = ini.value(QStringLiteral("oversized_percent"), d.oversizedPercent).toInt();
    const double lmin = ini.value(QStringLiteral("latency_min_ms"), d.minLatencyMs).toDouble();
    const double lmax = ini.value(QStringLiteral("latency_max_ms"), d.maxLatencyMs).toDouble();
    const int count = ini.value(QStringLiteral("default_packets"), d.defaultPacketCount).toInt();
    const bool rep = ini.value(QStringLiteral("repeatable"), d.repeatable).toBool();
    const int seed = ini.value(QStringLiteral("seed"), static_cast<int>(d.seed)).toInt();
    ini.endGroup();
    const QString themeName = ini.value(QStringLiteral("ui/theme"), QStringLiteral("light")).toString();

    unsafeSpin_->setValue(unsafe);
    dropSpin_->setValue(drop);
    oversizeSpin_->setValue(over);
    latMin_->setValue(lmin);
    latMax_->setValue(lmax);
    defaultCount_->setValue(count);
    repeatable_->setChecked(rep);
    seedSpin_->setEnabled(rep);
    seedSpin_->setValue(seed);
    packetCount_->setValue(count);
    syncConfigFromUi();

    ThemeManager::Theme t = ThemeManager::themeFromName(themeName);
    themeBox_->blockSignals(true);
    themeBox_->setCurrentIndex(t == ThemeManager::Theme::Dark ? 1 : 0);
    themeBox_->blockSignals(false);
    theme_->apply(t);
}

void MainWindow::saveUiSettings() {
    syncConfigFromUi();
    QSettings ini(DatabaseManager::configPath(), QSettings::IniFormat);
    ini.beginGroup(QStringLiteral("simulation"));
    ini.setValue(QStringLiteral("unsafe_percent"), config_.unsafePacketPercent);
    ini.setValue(QStringLiteral("drop_percent"), config_.dropPercent);
    ini.setValue(QStringLiteral("oversized_percent"), config_.oversizedPercent);
    ini.setValue(QStringLiteral("latency_min_ms"), config_.minLatencyMs);
    ini.setValue(QStringLiteral("latency_max_ms"), config_.maxLatencyMs);
    ini.setValue(QStringLiteral("default_packets"), config_.defaultPacketCount);
    ini.setValue(QStringLiteral("repeatable"), config_.repeatable);
    ini.setValue(QStringLiteral("seed"), static_cast<int>(config_.seed));
    ini.endGroup();
    ini.setValue(QStringLiteral("ui/theme"), ThemeManager::themeName(theme_->current()).toLower());
    ini.sync();
}

// ---------- database glue ----------

void MainWindow::openConnectionDialog() {
    ConnectionDialog dlg(DatabaseManager::loadSettings(), this);
    if (dlg.exec() != QDialog::Accepted) return;
    ConnectionSettings s = dlg.settings();
    if (connectWith(s, false)) {
        DatabaseManager::saveSettings(s);
    }
}

bool MainWindow::connectWith(const ConnectionSettings& s, bool quiet) {
    QApplication::setOverrideCursor(Qt::WaitCursor);
    QString err;
    bool ok = db_.connect(s, &err);
    QApplication::restoreOverrideCursor();
    if (!ok) {
        updateDbIndicator();
        if (quiet) status(QStringLiteral("MySQL not connected: %1").arg(err.section(QLatin1Char('\n'), 0, 1)), 12000);
        else QMessageBox::warning(this, QStringLiteral("MySQL connection failed"), err);
        return false;
    }
    pingTimer_->start();
    refreshAllFromDb();
    status(QStringLiteral("Connected: %1").arg(db_.serverInfo()));
    return true;
}

void MainWindow::disconnectDatabase() {
    pingTimer_->stop();
    db_.disconnect();
    refreshAllFromDb();
    status(QStringLiteral("Disconnected. Offline demo mode."));
}

void MainWindow::refreshAllFromDb() {
    updateDbIndicator();
    refreshTopology();
    refreshCombos();
    refreshAlerts();
    refreshReports();
}

void MainWindow::updateDbIndicator() {
    const bool on = db_.isConnected();
    dbIndicator_->setText(on ? QStringLiteral("  MySQL connected  ") : QStringLiteral("  MySQL offline  "));
    dbIndicator_->setProperty("connected", on);
    dbIndicator_->style()->unpolish(dbIndicator_);
    dbIndicator_->style()->polish(dbIndicator_);
    connectBtn_->setText(on ? QStringLiteral("Reconnect DB") : QStringLiteral("Connect DB"));
    sbDb_->setText(on ? db_.serverInfo() : QStringLiteral("Offline demo mode"));
    if (connInfo_) connInfo_->setText(on ? db_.serverInfo() : QStringLiteral("Not connected"));
}

void MainWindow::pingDatabase() {
    if (!db_.isConnected()) {
        pingTimer_->stop();
        updateDbIndicator();
        status(QStringLiteral("Lost connection to MySQL. Use Connect DB to reconnect."), 15000);
    }
}

bool MainWindow::requireDb(const QString& action) {
    if (db_.isConnected()) return true;
    updateDbIndicator();
    QMessageBox::warning(this, QStringLiteral("MySQL not connected"),
                         QStringLiteral("You need a MySQL connection to %1.\n\nClick 'Connect DB' on the Dashboard.").arg(action));
    return false;
}

// ---------- helpers ----------

void MainWindow::fillTable(QTableWidget* table, const QueryResult& r) {
    table->setSortingEnabled(false);
    table->setUpdatesEnabled(false);
    table->clear();
    table->setColumnCount(r.headers.size());
    table->setHorizontalHeaderLabels(r.headers);
    table->setRowCount(r.rows.size());
    for (int row = 0; row < r.rows.size(); ++row) {
        const QStringList& cols = r.rows[row];
        for (int c = 0; c < cols.size() && c < r.headers.size(); ++c) {
            auto* it = new QTableWidgetItem;
            bool isInt = false, isNum = false;
            qlonglong iv = cols[c].toLongLong(&isInt);
            double dv = isInt ? 0 : cols[c].toDouble(&isNum);
            // numbers sort as numbers
            if (isInt) it->setData(Qt::DisplayRole, iv);
            else if (isNum && !cols[c].contains(QLatin1Char('e'), Qt::CaseInsensitive)) it->setData(Qt::DisplayRole, dv);
            else it->setText(cols[c]);
            it->setFlags(it->flags() & ~Qt::ItemIsEditable);
            table->setItem(row, c, it);
        }
    }
    table->resizeColumnsToContents();
    for (int c = 0; c < table->columnCount(); ++c) {
        if (table->columnWidth(c) > 420) table->setColumnWidth(c, 420);
    }
    table->setUpdatesEnabled(true);
    table->setSortingEnabled(true);
}

void MainWindow::status(const QString& text, int ms) { statusBar()->showMessage(text, ms); }
