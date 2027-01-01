#pragma once

#include "core/RuleEngine.h"
#include "core/SimulationConfig.h"
#include "core/TrafficSimulator.h"
#include "db/DatabaseManager.h"
#include "ui/ThemeManager.h"

#include <QMainWindow>
#include <QVector>

class QCheckBox;
class QComboBox;
class QDoubleSpinBox;
class QFrame;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QSlider;
class QSpinBox;
class QStackedWidget;
class QTabWidget;
class QTableWidget;
class QTextEdit;
class QTimer;

// Tabbed dashboard. Only talks to the
// engine and DatabaseManager, never SQL.
class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(ThemeManager* theme, QWidget* parent = nullptr);
    ~MainWindow() override;

protected:
    void closeEvent(QCloseEvent* event) override;

private:
    // tab builders
    QWidget* buildTopologyTab();
    QWidget* buildInspectorTab();
    QWidget* buildDashboardTab();
    QWidget* buildAlertsTab();
    QWidget* buildAuditTab();
    QWidget* buildSettingsTab();
    QFrame* makeMetricCard(const QString& label, QLabel** valueOut);

    // database
    void openConnectionDialog();
    bool connectWith(const ConnectionSettings& s, bool quiet);
    void disconnectDatabase();
    void updateDbIndicator();
    void pingDatabase();
    bool requireDb(const QString& action);
    void refreshAllFromDb();

    // topology tab
    void refreshTopology();
    void addSubnet();
    void addDevice();
    void addInterface();

    // dashboard
    void startSimulation();
    void simulationTick();
    void finishSimulation(bool aborted);
    void saveSession();
    void appendFeedRow(const Packet& p);
    void updateMetrics();
    void resetMetrics();

    // inspector
    void updateInspectorMode();
    void runAvlRange();
    void runAvlSearch();
    void showInOrder();
    void runSelfTest();
    void refreshTreePreview();
    void showPacketRows(const DoublyLinkedList<Packet*>& list, int limit);

    // alerts tab
    void refreshAlerts();
    void acknowledgeSelected();
    void createReport();
    void refreshReports();
    void refreshCombos();

    // audit tab
    void auditSelectionChanged();
    void runAuditQuery();

    // settings tab
    void applyTheme(ThemeManager::Theme t);
    void syncConfigFromUi();
    void loadUiSettings();
    void saveUiSettings();
    void resetSimulationDefaults();

    // helpers
    static void fillTable(QTableWidget* table, const QueryResult& r);
    static void colorSeverity(QTableWidget* table, int column);
    void status(const QString& text, int ms = 6000);
    QString offsetText(qint64 us) const;

    ThemeManager* theme_;
    DatabaseManager db_;
    TrafficSimulator sim_;
    RuleEngine rules_;
    SimulationConfig config_;

    QVector<Interface> interfaces_;
    QVector<Analyst> analysts_;
    QVector<Subnet> subnets_;
    QVector<Device> devices_;
    QVector<SessionInfo> sessions_;

    QTimer* simTimer_ = nullptr;
    QTimer* pingTimer_ = nullptr;
    int perTick_ = 1;
    bool sessionSaved_ = false;
    bool usingDemoTopology_ = true;
    QString runScenario_;
    QString runSessionName_;
    int runAnalystId_ = -1;

    QTabWidget* tabs_ = nullptr;

    // topology widgets
    QTableWidget* subnetTable_ = nullptr;
    QTableWidget* deviceTable_ = nullptr;
    QTableWidget* interfaceTable_ = nullptr;
    QLineEdit* subnetName_ = nullptr;
    QLineEdit* subnetCidr_ = nullptr;
    QSpinBox* subnetVlan_ = nullptr;
    QLineEdit* subnetDesc_ = nullptr;
    QLineEdit* devHostname_ = nullptr;
    QComboBox* devType_ = nullptr;
    QLineEdit* devOs_ = nullptr;
    QCheckBox* devActive_ = nullptr;
    QComboBox* devSubnet_ = nullptr;
    QStackedWidget* devSubtype_ = nullptr;
    QLineEdit* hostDept_ = nullptr;
    QLineEdit* hostEndpoint_ = nullptr;
    QComboBox* routerProto_ = nullptr;
    QSpinBox* routerMax_ = nullptr;
    QComboBox* fwMode_ = nullptr;
    QSpinBox* fwMax_ = nullptr;
    QComboBox* ifDevice_ = nullptr;
    QLineEdit* ifName_ = nullptr;
    QLineEdit* ifIp_ = nullptr;
    QLineEdit* ifMac_ = nullptr;
    QSpinBox* ifBandwidth_ = nullptr;
    QComboBox* ifStatus_ = nullptr;
    QLabel* topologyHint_ = nullptr;

    // inspector widgets
    QComboBox* indexChoice_ = nullptr;
    QDoubleSpinBox* rangeMin_ = nullptr;
    QDoubleSpinBox* rangeMax_ = nullptr;
    QDoubleSpinBox* searchKey_ = nullptr;
    QLabel* rangeUnit_ = nullptr;
    QLabel* keyHint_ = nullptr;
    QLabel* lookupResult_ = nullptr;
    QLabel* treeStats_ = nullptr;
    QTableWidget* inspectorTable_ = nullptr;
    QPlainTextEdit* treePreview_ = nullptr;

    // dashboard widgets
    QLineEdit* sessionName_ = nullptr;
    QComboBox* scenarioBox_ = nullptr;
    QSpinBox* packetCount_ = nullptr;
    QComboBox* analystBox_ = nullptr;
    QPushButton* simulateBtn_ = nullptr;
    QPushButton* stopBtn_ = nullptr;
    QPushButton* saveBtn_ = nullptr;
    QPushButton* connectBtn_ = nullptr;
    QLabel* dbIndicator_ = nullptr;
    QProgressBar* progress_ = nullptr;
    QTableWidget* feedTable_ = nullptr;
    QPlainTextEdit* alertLog_ = nullptr;
    QLabel* mTotal_ = nullptr;
    QLabel* mTcp_ = nullptr;
    QLabel* mUdp_ = nullptr;
    QLabel* mIcmp_ = nullptr;
    QLabel* mDropped_ = nullptr;
    QLabel* mAlerts_ = nullptr;
    QLabel* mHeight_ = nullptr;
    QLabel* mRotations_ = nullptr;
    QLabel* mBalanced_ = nullptr;
    QLabel* rotationDetail_ = nullptr;
    QLabel* topologySource_ = nullptr;

    // alerts widgets
    QComboBox* alertFilter_ = nullptr;
    QTableWidget* alertTable_ = nullptr;
    QComboBox* reportSession_ = nullptr;
    QComboBox* reportAnalyst_ = nullptr;
    QLineEdit* reportTitle_ = nullptr;
    QTextEdit* reportSummary_ = nullptr;
    QTextEdit* reportRecommendation_ = nullptr;
    QComboBox* reportStatus_ = nullptr;
    QTableWidget* reportTable_ = nullptr;

    // audit widgets
    QComboBox* auditBox_ = nullptr;
    QLabel* auditQuestion_ = nullptr;
    QTextEdit* auditSql_ = nullptr;
    QTableWidget* auditTable_ = nullptr;
    QLabel* auditInfo_ = nullptr;

    // settings widgets
    QComboBox* themeBox_ = nullptr;
    QSlider* unsafeSlider_ = nullptr;
    QSpinBox* unsafeSpin_ = nullptr;
    QSlider* dropSlider_ = nullptr;
    QSpinBox* dropSpin_ = nullptr;
    QSlider* oversizeSlider_ = nullptr;
    QSpinBox* oversizeSpin_ = nullptr;
    QDoubleSpinBox* latMin_ = nullptr;
    QDoubleSpinBox* latMax_ = nullptr;
    QSpinBox* defaultCount_ = nullptr;
    QCheckBox* repeatable_ = nullptr;
    QSpinBox* seedSpin_ = nullptr;
    QLabel* connInfo_ = nullptr;

    // status bar
    QLabel* sbDb_ = nullptr;
    QLabel* sbBuffer_ = nullptr;
};
