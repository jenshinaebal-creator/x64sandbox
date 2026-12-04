#pragma once

#include <QWidget>

class QPlainTextEdit;

class ConsoleTab : public QWidget {
    Q_OBJECT
public:
    explicit ConsoleTab(QWidget* parent = nullptr);
    void append(const QString& level, const QString& text);
    void clearAll();

private:
    QPlainTextEdit* view_ = nullptr;
};
