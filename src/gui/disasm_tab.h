#pragma once

#include "gui/records.h"

#include <QSet>
#include <QVector>
#include <QWidget>

class QLabel;
class QLineEdit;
class QPlainTextEdit;

class DisasmTab : public QWidget {
    Q_OBJECT
public:
    explicit DisasmTab(QWidget* parent = nullptr);

    void addRecords(const QVector<TraceRecord>& records);
    void clearAll();
    void setRip(quint64 rip);
    void setBreakpoints(const QSet<quint64>& breakpoints);
    void setIs64(bool is64);
    QString filterText() const;
    void setFilterText(const QString& text);
    void goToRip();
    QVector<TraceRecord> allRecords() const { return records_; }

signals:
    void breakpointToggled(quint64 address);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void rebuild();
    void scheduleRebuild();
    quint64 addressAtBlock(int blockNumber) const;
    QString formatRecord(const TraceRecord& record) const;

    QPlainTextEdit* view_ = nullptr;
    QLineEdit* filter_ = nullptr;
    QLabel* rip_ = nullptr;
    QLabel* status_ = nullptr;
    QVector<TraceRecord> records_;
    QSet<quint64> breakpoints_;
    quint64 currentRip_ = 0;
    int addressDigits_ = 16;
    bool rebuildQueued_ = false;
};
