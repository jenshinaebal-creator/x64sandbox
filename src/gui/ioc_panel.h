#pragma once

#include "gui/records.h"

#include <QString>
#include <QVector>
#include <QWidget>

class QComboBox;
class QLabel;
class QLineEdit;
class QPoint;
class QTableWidget;

// Read-only view of extracted indicators of compromise. Kind/value filtering is
// client-side over the last full set, so narrowing the view never discards data.
class IocPanel : public QWidget {
    Q_OBJECT
public:
    explicit IocPanel(QWidget* parent = nullptr);

    void setIocs(const QVector<IocRecord>& iocs);
    void clearAll();
    void setLightTheme(bool light);

signals:
    void addressActivated(quint64 address);

private:
    void refreshKindFilter();
    void scheduleRebuild();
    void rebuild();
    void updateCountLabel(int shown);
    void setStatusText(const QString& text, const char* color);
    void showContextMenu(const QPoint& pos);
    void exportCsv();
    QString visibleCsv() const;
    void applyTheme();

    QComboBox* kindFilter_ = nullptr;
    QLineEdit* filter_ = nullptr;
    QLabel* count_ = nullptr;
    QLabel* status_ = nullptr;
    QTableWidget* table_ = nullptr;
    QVector<IocRecord> iocs_;
    QVector<IocRecord> visible_; // exactly the rows rendered, in table order
    bool rebuildQueued_ = false;
    bool light_ = false;
};
