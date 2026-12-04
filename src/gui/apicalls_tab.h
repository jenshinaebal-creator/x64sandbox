#pragma once

#include "gui/records.h"

#include <QWidget>

class QLabel;
class QLineEdit;
class QTableWidget;

class ApiCallsTab : public QWidget {
    Q_OBJECT
public:
    explicit ApiCallsTab(QWidget* parent = nullptr);
    void addRecords(const QVector<ApiRecord>& records);
    void clearAll();

private:
    void rebuild();
    bool matches(const ApiRecord& r) const;

    QLineEdit* filter_ = nullptr;
    QLabel* count_ = nullptr;
    QTableWidget* table_ = nullptr;
    QVector<ApiRecord> records_;
    bool rebuildQueued_ = false;
};
