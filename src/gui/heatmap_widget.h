#pragma once

#include "gui/records.h"

#include <QElapsedTimer>
#include <QImage>
#include <QThreadPool>
#include <QVector>
#include <QWidget>

#include <atomic>
#include <memory>

// Code-coverage strip. The binning and gradient rasterization run on a worker
// pool via QRunnable; the GUI thread only draws the finished QImage. The shared
// alive flag stops a late render from touching a destroyed widget.
class HeatmapWidget : public QWidget {
    Q_OBJECT
public:
    explicit HeatmapWidget(QWidget* parent = nullptr);
    ~HeatmapWidget() override;

    void addRecords(const QVector<TraceRecord>& records);
    void clearAll();
    void setAddressRange(quint64 lo, quint64 hi);
    QSize sizeHint() const override;

    // Called on the GUI thread by the queued completion of a render job.
    void setRendered(const QImage& image, quint64 peak, quint64 generation);

protected:
    void paintEvent(QPaintEvent* event) override;

private:
    struct SharedState {
        std::atomic_bool alive{true};
        std::atomic_bool busy{false};
    };

    void scheduleRender();

    QVector<quint64> addresses_;
    QThreadPool pool_;
    std::shared_ptr<SharedState> shared_;
    QImage image_;
    QElapsedTimer sinceRender_;
    quint64 lo_ = 0;
    quint64 hi_ = 0;
    quint64 generation_ = 0;
    quint64 rendered_ = 0;
    quint64 maxHits_ = 0;
    bool delayed_ = false;
};
