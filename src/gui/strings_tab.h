#pragma once

#include "gui/records.h"

#include <QWidget>

class QLabel;
class QLineEdit;
class QTableWidget;

class StringsTab : public QWidget {
    Q_OBJECT
public:
    explicit StringsTab(QWidget* parent = nullptr);
    void setStrings(const QVector<StringRecord>& strings);
    void clearAll();
    void setFilterText(const QString& text);
    QVector<StringRecord> allStrings() const { return strings_; }

signals:
    void refreshRequested();

private:
    void applyFilter();

    QLineEdit* filter_ = nullptr;
    QLabel* count_ = nullptr;
    QTableWidget* table_ = nullptr;
    QVector<StringRecord> strings_;
};
