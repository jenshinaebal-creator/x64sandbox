#include "gui/heatmap_widget.h"

#include <QMetaObject>
#include <QPainter>
#include <QPointer>
#include <QRunnable>
#include <QTimer>

#include <algorithm>
#include <cmath>
#include <vector>

namespace {

constexpr int kImageWidth = 1024;
constexpr int kImageHeight = 96;
constexpr int kMaxAddresses = 131072;

struct HeatmapJob {
    std::shared_ptr<const std::vector<quint64>> addresses;
    std::shared_ptr<std::atomic_bool> alive;
    std::shared_ptr<std::atomic_bool> busy;
    QPointer<HeatmapWidget> widget;
    quint64 lo = 0;
    quint64 hi = 0;
    quint64 generation = 0;

    static QImage render(const std::vector<quint64>& addrs, quint64 lo, quint64 hi,
                         quint64& maxHits)
    {
        QImage image(kImageWidth, kImageHeight, QImage::Format_ARGB32);
        image.fill(QColor("#0b0e13"));
        if (addrs.empty()) {
            maxHits = 0;
            return image;
        }

        if (lo == 0 && hi == 0) {
            auto range = std::minmax_element(addrs.begin(), addrs.end());
            lo = *range.first;
            hi = *range.second;
        }
        if (hi <= lo) {
            hi = lo + 1;
        }

        std::vector<quint32> bins(kImageWidth, 0);
        for (quint64 addr : addrs) {
            if (addr < lo || addr > hi) continue;
            const quint64 span = hi - lo;
            int bin = (int)(((addr - lo) * (kImageWidth - 1)) / span);
            bin = std::clamp(bin, 0, kImageWidth - 1);
            if (bins[bin] < 0xFFFFFFFFu) bins[bin]++;
        }

        quint32 peak = 0;
        for (quint32 v : bins) peak = std::max(peak, v);
        maxHits = peak;

        const double denom = std::log1p((double)peak);
        QPainter p(&image);
        p.setRenderHint(QPainter::Antialiasing, false);

        // Faint column guides every 128 px keep the strip readable as a scale.
        p.setPen(QPen(QColor("#18202a"), 1));
        for (int x = 0; x < kImageWidth; x += 128)
            p.drawLine(x, 0, x, kImageHeight);

        for (int x = 0; x < kImageWidth; x++) {
            const quint32 count = bins[x];
            if (!count) continue;
            const double t = denom > 0.0 ? std::log1p((double)count) / denom : 0.0;
            QColor color;
            if (t < 0.35) {
                const double k = t / 0.35;
                color = QColor((int)(40 + 20 * k), (int)(90 + 60 * k), (int)(150 + 45 * k));
            } else if (t < 0.7) {
                const double k = (t - 0.35) / 0.35;
                color = QColor((int)(60 + 195 * k), (int)(150 + 30 * k), (int)(195 - 135 * k));
            } else {
                const double k = (t - 0.7) / 0.3;
                color = QColor((int)(255 - 40 * k), (int)(180 - 100 * k), (int)(60 - 20 * k));
            }
            const int height = std::max(2, (int)(t * (kImageHeight - 4)));
            p.fillRect(x, kImageHeight - height, 1, height, color);
        }
        return image;
    }

    void run()
    {
        if (!alive || !alive->load()) {
            busy->store(false);
            return;
        }
        quint64 peak = 0;
        const QImage image = render(*addresses, lo, hi, peak);

        busy->store(false);

        QPointer<HeatmapWidget> target = widget;
        const quint64 gen = generation;
        if (!target) return;
        QMetaObject::invokeMethod(
            target.data(),
            [target, image, peak, gen] {
                if (!target) return;
                target->setRendered(image, peak, gen);
            },
            Qt::QueuedConnection);
    }
};

class HeatmapTask : public QRunnable {
public:
    explicit HeatmapTask(HeatmapJob job) : job_(std::move(job)) {}
    void run() override { job_.run(); }

private:
    HeatmapJob job_;
};

} // namespace

HeatmapWidget::HeatmapWidget(QWidget* parent) : QWidget(parent)
{
    shared_ = std::make_shared<SharedState>();
    pool_.setMaxThreadCount(1);
    sinceRender_.start();
    setMinimumHeight(110);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    setToolTip("Executed-code coverage for the mapped image. "
               "Height of each column is log-scaled hit count.");
}

HeatmapWidget::~HeatmapWidget()
{
    shared_->alive.store(false);
    pool_.waitForDone(2000);
}

QSize HeatmapWidget::sizeHint() const
{
    return QSize(640, 140);
}

void HeatmapWidget::setAddressRange(quint64 lo, quint64 hi)
{
    lo_ = lo;
    hi_ = hi;
    scheduleRender();
}

void HeatmapWidget::addRecords(const QVector<TraceRecord>& records)
{
    if (records.isEmpty()) return;
    const int before = addresses_.size();
    for (const TraceRecord& record : records) {
        if (!record.rip) continue;
        addresses_.push_back(record.rip);
    }
    if (addresses_.size() > kMaxAddresses) {
        addresses_.remove(0, addresses_.size() - kMaxAddresses);
    }
    if (addresses_.size() == before && generation_ != 0) return;

    // Cap rasterization at a few frames per second; trace batches arrive at the
    // render cadence and a full rebin is not cheap at 131k addresses.
    if (sinceRender_.elapsed() >= 250) {
        sinceRender_.restart();
        scheduleRender();
    } else if (!delayed_) {
        delayed_ = true;
        QTimer::singleShot(260, this, [this] {
            delayed_ = false;
            sinceRender_.restart();
            scheduleRender();
        });
    }
}

void HeatmapWidget::clearAll()
{
    addresses_.clear();
    image_ = QImage();
    maxHits_ = 0;
    lo_ = 0;
    hi_ = 0;
    rendered_ = ++generation_;
    update();
}

void HeatmapWidget::scheduleRender()
{
    if (!shared_->alive.load()) return;
    generation_++;
    if (shared_->busy.exchange(true)) return;

    HeatmapJob job;
    job.addresses = std::make_shared<const std::vector<quint64>>(
        addresses_.begin(), addresses_.end());
    job.alive = std::shared_ptr<std::atomic_bool>(shared_, &shared_->alive);
    job.busy = std::shared_ptr<std::atomic_bool>(shared_, &shared_->busy);
    job.widget = this;
    job.lo = lo_;
    job.hi = hi_;
    job.generation = generation_;
    pool_.start(new HeatmapTask(std::move(job)));
}

void HeatmapWidget::setRendered(const QImage& image, quint64 peak, quint64 generation)
{
    if (generation < rendered_) return;
    rendered_ = generation;
    image_ = image;
    maxHits_ = peak;
    update();
    if (generation_ > rendered_) scheduleRender();
}

void HeatmapWidget::paintEvent(QPaintEvent* event)
{
    (void)event;
    QPainter p(this);
    p.fillRect(rect(), QColor("#0b0e13"));

    const QRect card = rect().adjusted(0, 0, -1, -1);
    p.setPen(QColor("#232b35"));
    p.drawRect(card);

    if (!image_.isNull()) {
        const QRect target = card.adjusted(0, 0, 0, 0);
        p.drawImage(target, image_);
    } else {
        p.setPen(QColor("#6f7c8c"));
        p.drawText(card, Qt::AlignCenter, "coverage heatmap: waiting for execution");
    }

    p.setPen(QColor("#9fb0c4"));
    QFont f("DejaVu Sans Mono", 8);
    p.setFont(f);
    const QString range = (lo_ || hi_)
        ? QString("%1 - %2").arg(lo_, 0, 16).arg(hi_, 0, 16)
        : QString("auto range");
    p.drawText(card.adjusted(7, 4, -7, 0), Qt::AlignRight | Qt::AlignTop,
               QString("peak %1").arg(maxHits_));
    p.drawText(card.adjusted(7, 0, -7, 4), Qt::AlignLeft | Qt::AlignBottom, range);
}
