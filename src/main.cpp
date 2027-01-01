#include "ui/MainWindow.h"
#include "ui/ThemeManager.h"

#include <QApplication>
#include <QMessageBox>

#include <exception>

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("PacketPulse"));
    QApplication::setOrganizationName(QStringLiteral("PacketPulse"));
    QApplication::setApplicationVersion(QStringLiteral("1.0"));

    ThemeManager theme(&app);
    theme.loadFonts();
    theme.apply(ThemeManager::Theme::Light);

    try {
        MainWindow window(&theme);
        window.show();
        return app.exec();
    } catch (const std::exception& e) {
        // last safety net
        QMessageBox::critical(nullptr, QStringLiteral("PacketPulse"),
                              QStringLiteral("Unexpected error: %1").arg(QString::fromUtf8(e.what())));
        return 1;
    }
}
