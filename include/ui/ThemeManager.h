#pragma once

#include <QString>

class QApplication;

// Loads light/dark QSS and the Satoshi font
class ThemeManager {
public:
    enum class Theme { Light, Dark };

    explicit ThemeManager(QApplication* app);

    void loadFonts();                 // Satoshi or fallback
    bool apply(Theme theme);
    Theme current() const { return current_; }
    QString fontFamily() const { return family_; }
    bool satoshiLoaded() const { return satoshi_; }

    static QString themeName(Theme t) { return t == Theme::Dark ? QStringLiteral("Dark") : QStringLiteral("Light"); }
    static Theme themeFromName(const QString& name) {
        return name.compare(QLatin1String("dark"), Qt::CaseInsensitive) == 0 ? Theme::Dark : Theme::Light;
    }

private:
    QApplication* app_;
    Theme current_ = Theme::Light;
    QString family_;
    bool satoshi_ = false;
};
