#include "gui/memmap_tab.h"

#include <QAction>
#include <QClipboard>
#include <QColor>
#include <QEvent>
#include <QFont>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPushButton>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <algorithm>

namespace {

constexpr int kColumnBase = 0;
constexpr int kColumnEnd = 1;
constexpr int kColumnSize = 2;
constexpr int kColumnProtect = 3;
constexpr int kColumnFlags = 4;
constexpr int kColumnCount = 5;

QString hexDigits(quint64 value, int minWidth)
{
    QString text = QString::number(value, 16).toUpper();
    if (text.size() < minWidth) text.prepend(QString(minWidth - text.size(), QLatin1Char('0')));
    return text;
}

QString formatAddress(quint64 value)
{
    return QLatin1String("0x") + hexDigits(value, 16);
}

QString formatHex(quint64 value)
{
    return QLatin1String("0x") + hexDigits(value, 2);
}

QString formatSize(quint64 bytes)
{
    if (bytes < 1024) return QString("%1 B").arg(bytes);
    if (bytes < 1024ULL * 1024ULL) return QString("%1 KiB").arg(QString::number(bytes / 1024.0, 'f', 1));
    if (bytes < 1024ULL * 1024ULL * 1024ULL)
        return QString("%1 MiB").arg(QString::number(bytes / (1024.0 * 1024.0), 'f', 1));
    return QString("%1 GiB").arg(QString::number(bytes / (1024.0 * 1024.0 * 1024.0), 'f', 1));
}

// Canonical Win32 page protection values. 0x100+ are modifiers on top of the
// base rights, not distinct base protections.
QString protectBaseName(quint64 protect)
{
    switch (protect & 0xFF) {
    case 0x01: return "NOACCESS";
    case 0x02: return "R";
    case 0x04: return "RW";
    case 0x08: return "WC";
    case 0x10: return "X";
    case 0x20: return "RX";
    case 0x40: return "RWX";
    case 0x80: return "XWC";
    default: return formatHex(protect & 0xFF);
    }
}

QString formatProtect(quint64 protect)
{
    QString text = protectBaseName(protect);
    const quint64 modifiers = protect & ~0xFFULL;
    if (modifiers != 0) {
        QStringList parts;
        if (modifiers & 0x100ULL) parts << "GUARD";
        if (modifiers & 0x200ULL) parts << "NOCACHE";
        if (modifiers & 0x400ULL) parts << "WRITECOMBINE";
        const quint64 known = 0x100ULL | 0x200ULL | 0x400ULL;
        if ((modifiers & ~known) != 0) parts << formatHex(modifiers & ~known);
        if (!parts.isEmpty()) text += QLatin1Char('+') + parts.join(QLatin1Char('+'));
    }
    return QString("%1 (%2)").arg(text, formatHex(protect));
}

bool isNoAccess(quint64 protect)
{
    return (protect & 0xFF) == 0x01;
}

QString pluralRegions(int count)
{
    return count == 1 ? QString("1 region") : QString("%1 regions").arg(count);
}

} // namespace

MemMapTab::MemMapTab(QWidget* parent) : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(6, 6, 6, 6);

    auto* bar = new QHBoxLayout;
    filter_ = new QLineEdit(this);
    filter_->setPlaceholderText("Filter by base, size, protection...");
    connect(filter_, &QLineEdit::textChanged, this, [this] {
        rebuild();
        updateStatus();
    });
    bar->addWidget(filter_, 1);

    auto* refresh = new QPushButton("Refresh", this);
    connect(refresh, &QPushButton::clicked, this, &MemMapTab::refreshRequested);
    bar->addWidget(refresh);

    status_ = new QLabel(QString(), this);
    status_->setObjectName("hintLabel");
    bar->addWidget(status_);
    layout->addLayout(bar);

    table_ = new QTableWidget(this);
    table_->setColumnCount(kColumnCount);
    table_->setHorizontalHeaderLabels({"Base", "End", "Size", "Protect", "Flags"});
    table_->horizontalHeader()->setSectionResizeMode(kColumnBase, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(kColumnEnd, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(kColumnSize, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(kColumnProtect, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(kColumnFlags, QHeaderView::Stretch);
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setWordWrap(false);
    table_->setSortingEnabled(false);
    table_->setObjectName("monoTable");

    connect(table_, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
        if (row < 0 || row >= visible_.size()) return;
        emit gotoRequested(visible_[row].base);
    });
    table_->installEventFilter(this);

    table_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(table_, &QTableWidget::customContextMenuRequested, this,
            &MemMapTab::showContextMenu);
    layout->addWidget(table_, 1);

    updateStatus();
}

bool MemMapTab::eventFilter(QObject* watched, QEvent* event)
{
    if (watched == table_ && event->type() == QEvent::KeyPress) {
        auto* key = static_cast<QKeyEvent*>(event);
        if (key->key() == Qt::Key_Return || key->key() == Qt::Key_Enter) {
            const int row = table_->currentRow();
            if (row >= 0 && row < visible_.size()) {
                emit gotoRequested(visible_[row].base);
                return true;
            }
        }
    }
    return QWidget::eventFilter(watched, event);
}

void MemMapTab::setRegions(const QVector<MemoryRegionInfo>& regions)
{
    regions_ = regions;
    std::sort(regions_.begin(), regions_.end(),
              [](const MemoryRegionInfo& a, const MemoryRegionInfo& b) { return a.base < b.base; });
    rebuild();
    updateStatus();
}

void MemMapTab::clearAll()
{
    regions_.clear();
    visible_.clear();
    table_->setRowCount(0);
    updateStatus();
}

void MemMapTab::rebuild()
{
    const QString needle = filter_->text().trimmed();

    table_->setUpdatesEnabled(false);
    table_->setRowCount(0);
    visible_.clear();

    const QFont mono("DejaVu Sans Mono", 9);
    for (const auto& r : regions_) {
        const QString baseText = formatAddress(r.base);
        const QString endText = formatAddress(r.base + r.size);
        const QString sizeText = formatSize(r.size);
        const QString protectText = formatProtect(r.protect);
        const QString flagsText = r.executable ? QString("exec") : QString("data");

        if (!needle.isEmpty()) {
            const QString hay = QStringList{baseText, endText, sizeText, protectText, flagsText}
                                    .join(QLatin1Char(' '));
            if (!hay.contains(needle, Qt::CaseInsensitive)) continue;
        }

        const int row = table_->rowCount();
        table_->insertRow(row);
        auto mk = [&](const QString& text) {
            auto* item = new QTableWidgetItem(text);
            item->setFont(mono);
            return item;
        };
        table_->setItem(row, kColumnBase, mk(baseText));
        table_->setItem(row, kColumnEnd, mk(endText));
        table_->setItem(row, kColumnSize, mk(sizeText));
        table_->setItem(row, kColumnProtect, mk(protectText));
        table_->setItem(row, kColumnFlags, mk(flagsText));

        // NOACCESS wins over exec: the row is not runnable as mapped.
        if (isNoAccess(r.protect)) {
            for (int c = 0; c < kColumnCount; c++) {
                if (auto* item = table_->item(row, c)) item->setForeground(QColor("#6f7c8c"));
            }
        } else if (r.executable) {
            for (int c = 0; c < kColumnCount; c++) {
                if (auto* item = table_->item(row, c)) item->setForeground(QColor("#61afef"));
            }
        }

        visible_.push_back(r);
    }

    table_->setUpdatesEnabled(true);
}

void MemMapTab::updateStatus()
{
    quint64 total = 0;
    for (const auto& r : regions_) total += r.size;

    QString countText = pluralRegions(regions_.size());
    if (!filter_->text().trimmed().isEmpty())
        countText = QString("%1 of %2").arg(visible_.size()).arg(countText);
    status_->setText(QString("%1 \u00b7 %2").arg(countText, formatSize(total)));
}

QString MemMapTab::rowText(int row) const
{
    QStringList parts;
    for (int c = 0; c < kColumnCount; c++) {
        if (auto* item = table_->item(row, c)) parts << item->text();
    }
    return parts.join(QLatin1Char(' '));
}

void MemMapTab::showContextMenu(const QPoint& pos)
{
    const int row = table_->rowAt(pos.y());
    if (row < 0 || row >= visible_.size()) return;

    const quint64 base = visible_[row].base;
    QMenu* menu = new QMenu(this);

    QAction* copyBase = menu->addAction("Copy base");
    connect(copyBase, &QAction::triggered, this, [base] {
        QGuiApplication::clipboard()->setText(formatAddress(base));
    });
    QAction* copyRow = menu->addAction("Copy row");
    connect(copyRow, &QAction::triggered, this, [this, row] {
        QGuiApplication::clipboard()->setText(rowText(row));
    });

    menu->exec(table_->viewport()->mapToGlobal(pos));
    menu->deleteLater();
}
