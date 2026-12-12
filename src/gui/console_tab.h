#pragma once

#include <QWidget>

class QPlainTextEdit;

class ConsoleTab : public QWidget {
    Q_OBJECT
public:
    explicit ConsoleTab(QWidget* parent = nullptr);
    void append(const QString& level, const QString& text);
    void clearAll();
    void setLightTheme(bool light);

private:
    QPlainTextEdit* view_ = nullptr;
    bool light_ = false;
};
