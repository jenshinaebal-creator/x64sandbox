#pragma once

#include "gui/records.h"

#include <QWidget>

class QLabel;
class QTableWidget;
class HeatmapWidget;
class IocPanel;

// Composite analysis dashboard: static sample facts, executed-code coverage,
// call frequency and the indicator list. Everything arrives pre-computed from
// the analysis thread, so this widget only formats and paints.
class AnalysisTab : public QWidget {
    Q_OBJECT
public:
    explicit AnalysisTab(QWidget* parent = nullptr);

    void setSampleInfo(const SampleInfo& info);
    void setIocs(const QVector<IocRecord>& iocs);
    void setApiStats(const QVector<ApiStat>& stats);
    void addTrace(const QVector<TraceRecord>& records);
    void setAddressRange(quint64 lo, quint64 hi);
    void clearAll();
    void setLightTheme(bool light);

signals:
    void iocAddressActivated(quint64 address);

private:
    QLabel* sampleName_ = nullptr;
    QLabel* sha256_ = nullptr;
    QLabel* md5_ = nullptr;
    QLabel* sampleMeta_ = nullptr;
    QLabel* sectionInfo_ = nullptr;
    QTableWidget* apiTable_ = nullptr;
    QLabel* apiCount_ = nullptr;
    HeatmapWidget* heatmap_ = nullptr;
    IocPanel* iocs_ = nullptr;
    quint64 totalCalls_ = 0;
};
