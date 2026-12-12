#pragma once

#include "gui/records.h"

#include <QWidget>

class QLabel;
class QTableWidget;

class RegistersTab : public QWidget {
    Q_OBJECT
public:
    explicit RegistersTab(QWidget* parent = nullptr);
    void updateSnapshot(const SnapshotData& snap);

private:
    QLabel* title_ = nullptr;
    QTableWidget* table_ = nullptr;
    QLabel* flags_ = nullptr;
    QLabel* threads_ = nullptr;
    int populatedRows_ = 0;
};
