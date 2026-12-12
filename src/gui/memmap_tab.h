#pragma once

#include "gui/records.h"

#include <QString>
#include <QVector>
#include <QWidget>

class QEvent;
class QLabel;
class QLineEdit;
class QPoint;
class QTableWidget;

// Read-only view of the guest address space. The worker hands over a finished
// snapshot; filtering and formatting stay on the GUI thread.
class MemMapTab : public QWidget {
    Q_OBJECT
public:
    explicit MemMapTab(QWidget* parent = nullptr);

    // Replaces the whole set. Rows are shown in ascending base order.
    void setRegions(const QVector<MemoryRegionInfo>& regions);
    void clearAll();

signals:
    void refreshRequested();
    void gotoRequested(quint64 address);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void rebuild();
    void updateStatus();
    void showContextMenu(const QPoint& pos);
    QString rowText(int row) const;

    QLineEdit* filter_ = nullptr;
    QLabel* status_ = nullptr;
    QTableWidget* table_ = nullptr;
    QVector<MemoryRegionInfo> regions_; // full set, kept across filters
    QVector<MemoryRegionInfo> visible_; // mirrors the rows currently shown
};
