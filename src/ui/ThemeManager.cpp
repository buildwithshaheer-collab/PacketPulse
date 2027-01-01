#include "ui/ThemeManager.h"

#include <QApplication>
#include <QDir>
#include <QFile>
#include <QFont>
#include <QFontDatabase>
#include <QStyleFactory>
#include <QTextStream>

ThemeManager::ThemeManager(QApplication* app) : app_(app) {
    // Fusion obeys QSS the same on every OS
    app_->setStyle(QStyleFactory::create(QStringLiteral("Fusion")));
}

void ThemeManager::loadFonts() {
    // bundled in qrc, or in fonts/ next to exe
    QStringList candidates = {QStringLiteral(":/fonts/Satoshi-Regular.ttf"), QStringLiteral(":/fonts/Satoshi-Medium.ttf"),
                              QStringLiteral(":/fonts/Satoshi-Bold.ttf"), QStringLiteral(":/fonts/Satoshi-Variable.ttf")};
    QDir local(QApplication::applicationDirPath() + QStringLiteral("/fonts"));
    const QStringList found = local.entryList({QStringLiteral("Satoshi*.ttf"), QStringLiteral("Satoshi*.otf")}, QDir::Files);
    for (const QString& f : found) candidates << local.absoluteFilePath(f);

    for (const QString& path : candidates) {
        if (!QFile::exists(path)) continue;
        int id = QFontDatabase::addApplicationFont(path);
        if (id >= 0 && !QFontDatabase::applicationFontFamilies(id).isEmpty()) {
            family_ = QFontDatabase::applicationFontFamilies(id).first();
            satoshi_ = true;
        }
    }
    // maybe installed system wide
    if (!satoshi_ && QFontDatabase::families().contains(QStringLiteral("Satoshi"))) {
        family_ = QStringLiteral("Satoshi");
        satoshi_ = true;
    }
    if (!satoshi_) {
        family_ = QFontDatabase::systemFont(QFontDatabase::GeneralFont).family();
    }
    QFont font(family_, 10);
    font.setStyleHint(QFont::SansSerif);
    app_->setFont(font);
}

bool ThemeManager::apply(Theme theme) {
    const QString path = theme == Theme::Dark ? QStringLiteral(":/themes/dark.qss") : QStringLiteral(":/themes/light.qss");
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return false;
    }
    QString css = QTextStream(&f).readAll();
    // font family goes in from code
    css.replace(QStringLiteral("@FONT@"), family_.isEmpty() ? QStringLiteral("sans-serif") : family_);
    app_->setStyleSheet(css);
    current_ = theme;
    return true;
}
