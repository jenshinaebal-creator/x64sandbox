#pragma once

#include "gui/records.h"

#include <QWidget>

class QLabel;
class QPlainTextEdit;

class DisasmTab : public QWidget {
    Q_OBJECT
public:
    explicit DisasmTab(QWidget* parent = nullptr);
    void addRecords(const QVector<TraceRecord>& records);
    void clearAll();
    void setRip(quint64 rip);

private:
    QPlainTextEdit* view_ = nullptr;
    QLabel* rip_ = nullptr;
    bool paused_ = false;
};
