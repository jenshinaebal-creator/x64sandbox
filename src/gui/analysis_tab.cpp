#include "gui/analysis_tab.h"

#include "gui/heatmap_widget.h"
#include "gui/ioc_panel.h"

#include <QFileInfo>
#include <QFont>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QSplitter>
#include <QTableWidget>
#include <QVBoxLayout>

#include <algorithm>

namespace {

QString humanBytes(quint64 n)
{
    const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double v = (double)n;
    int unit = 0;
    while (v >= 1024.0 && unit < 4) {
        v /= 1024.0;
        unit++;
    }
    if (unit == 0) return QString::number(n) + " B";
    return QString::number(v, 'f', 1) + " " + units[unit];
}

QLabel* valueLabel(QWidget* parent)
{
    auto* label = new QLabel("--", parent);
    label->setObjectName("monoLabel");
    label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    return label;
}

} // namespace

AnalysisTab::AnalysisTab(QWidget* parent) : QWidget(parent)
{
    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(8, 8, 8, 8);
    outer->setSpacing(8);

    auto* splitter = new QSplitter(Qt::Vertical, this);

    auto* top = new QWidget(this);
    auto* topLayout = new QHBoxLayout(top);
    topLayout->setContentsMargins(0, 0, 0, 0);
    topLayout->setSpacing(8);

    auto* card = new QWidget(top);
    card->setObjectName("analysisCard");
    auto* grid = new QGridLayout(card);
    grid->setContentsMargins(12, 10, 12, 10);
    grid->setHorizontalSpacing(14);
    grid->setVerticalSpacing(6);

    auto* heading = new QLabel("Sample", card);
    heading->setObjectName("sectionLabel");
    grid->addWidget(heading, 0, 0, 1, 4);

    sampleName_ = new QLabel("No sample loaded", card);
    sampleName_->setObjectName("monoLabel");
    sampleName_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    grid->addWidget(sampleName_, 1, 0, 1, 4);

    grid->addWidget(new QLabel("SHA-256", card), 2, 0);
    sha256_ = valueLabel(card);
    sha256_->setText("--");
    grid->addWidget(sha256_, 2, 1, 1, 3);
    grid->addWidget(new QLabel("MD5", card), 3, 0);
    md5_ = valueLabel(card);
    grid->addWidget(md5_, 3, 1, 1, 3);

    sampleMeta_ = valueLabel(card);
    grid->addWidget(new QLabel("Image", card), 4, 0);
    grid->addWidget(sampleMeta_, 4, 1, 1, 3);

    sectionInfo_ = valueLabel(card);
    grid->addWidget(new QLabel("Sections", card), 5, 0);
    grid->addWidget(sectionInfo_, 5, 1, 1, 3);

    grid->setColumnStretch(1, 1);
    topLayout->addWidget(card, 3);

    auto* heatCard = new QWidget(top);
    auto* heatLayout = new QVBoxLayout(heatCard);
    heatLayout->setContentsMargins(12, 10, 12, 10);
    auto* heatLabel = new QLabel("Execution coverage", heatCard);
    heatLabel->setObjectName("sectionLabel");
    heatLayout->addWidget(heatLabel);
    heatmap_ = new HeatmapWidget(heatCard);
    heatLayout->addWidget(heatmap_, 1);
    topLayout->addWidget(heatCard, 2);

    splitter->addWidget(top);

    auto* apiCard = new QWidget(this);
    auto* apiLayout = new QVBoxLayout(apiCard);
    apiLayout->setContentsMargins(0, 0, 0, 0);
    auto* apiBar = new QHBoxLayout;
    auto* apiHeading = new QLabel("API call frequency", apiCard);
    apiHeading->setObjectName("sectionLabel");
    apiBar->addWidget(apiHeading);
    apiBar->addStretch();
    apiCount_ = new QLabel("0 calls", apiCard);
    apiCount_->setObjectName("hintLabel");
    apiBar->addWidget(apiCount_);
    apiLayout->addLayout(apiBar);

    apiTable_ = new QTableWidget(apiCard);
    apiTable_->setColumnCount(4);
    apiTable_->setHorizontalHeaderLabels({"API", "Module", "Calls", "Share"});
    apiTable_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    apiTable_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    apiTable_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    apiTable_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    apiTable_->verticalHeader()->setVisible(false);
    apiTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    apiTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    apiTable_->setObjectName("monoTable");
    apiLayout->addWidget(apiTable_, 1);
    splitter->addWidget(apiCard);

    iocs_ = new IocPanel(this);
    splitter->addWidget(iocs_);
    splitter->setStretchFactor(0, 2);
    splitter->setStretchFactor(1, 3);
    splitter->setStretchFactor(2, 3);

    outer->addWidget(splitter, 1);

    connect(iocs_, &IocPanel::addressActivated, this, &AnalysisTab::iocAddressActivated);
}

void AnalysisTab::setSampleInfo(const SampleInfo& info)
{
    const QString name = info.path.isEmpty() ? QString("No sample loaded")
                                             : QFileInfo(info.path).fileName();
    sampleName_->setText(name.isEmpty() ? info.path : name);
    sampleName_->setToolTip(info.path);
    sha256_->setText(info.sha256.isEmpty() ? "--" : info.sha256);
    md5_->setText(info.md5.isEmpty() ? "--" : info.md5);
    sampleMeta_->setText(QString("%1 · %2 · entropy %3 · base 0x%4 · entry 0x%5")
                             .arg(humanBytes(info.size))
                             .arg(info.machine.isEmpty() ? "unknown arch" : info.machine)
                             .arg(info.entropy, 0, 'f', 2)
                             .arg(info.imageBase, 0, 16)
                             .arg(info.entryPoint, 0, 16));
    if (info.sectionNames.isEmpty()) {
        sectionInfo_->setText("--");
        sectionInfo_->setToolTip(QString());
    } else {
        sectionInfo_->setText(QString("%1 sections · %2")
                                  .arg(info.sections)
                                  .arg(info.sectionNames.join(", ")));
        sectionInfo_->setToolTip(info.sectionDetails.join("\n"));
    }
}

void AnalysisTab::setIocs(const QVector<IocRecord>& iocs)
{
    iocs_->setIocs(iocs);
}

void AnalysisTab::setApiStats(const QVector<ApiStat>& stats)
{
    totalCalls_ = 0;
    for (const ApiStat& stat : stats) totalCalls_ += stat.count;

    apiTable_->setUpdatesEnabled(false);
    apiTable_->setRowCount(0);
    QFont mono("DejaVu Sans Mono", 9);
    const int limit = std::min<int>((int)stats.size(), 200);
    for (int i = 0; i < limit; i++) {
        const ApiStat& stat = stats[i];
        int row = apiTable_->rowCount();
        apiTable_->insertRow(row);
        auto mk = [&](const QString& text) {
            auto* item = new QTableWidgetItem(text);
            item->setFont(mono);
            return item;
        };
        apiTable_->setItem(row, 0, mk(stat.name));
        apiTable_->setItem(row, 1, mk(stat.module));
        auto* count = mk(QString::number(stat.count));
        count->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        apiTable_->setItem(row, 2, count);
        auto* share = mk(QString());
        if (totalCalls_) {
            const double pct = 100.0 * (double)stat.count / (double)totalCalls_;
            share->setText(QString("%1%").arg(pct, 0, 'f', 1));
            share->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        }
        apiTable_->setItem(row, 3, share);
    }
    apiTable_->setUpdatesEnabled(true);
    apiCount_->setText(QString("%1 calls · top %2").arg(totalCalls_).arg(limit));
}

void AnalysisTab::addTrace(const QVector<TraceRecord>& records)
{
    heatmap_->addRecords(records);
}

void AnalysisTab::setAddressRange(quint64 lo, quint64 hi)
{
    heatmap_->setAddressRange(lo, hi);
}

void AnalysisTab::clearAll()
{
    sampleName_->setText("No sample loaded");
    sha256_->clear();
    md5_->clear();
    sampleMeta_->clear();
    sectionInfo_->clear();
    apiTable_->setRowCount(0);
    apiCount_->setText("0 calls");
    totalCalls_ = 0;
    heatmap_->clearAll();
    iocs_->clearAll();
}

void AnalysisTab::setLightTheme(bool light)
{
    iocs_->setLightTheme(light);
}
