#include "gui/disasm_tab.h"

#include <QClipboard>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMouseEvent>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QTextCursor>
#include <QTextBlock>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>

namespace {

constexpr int kMaxRecords = 40000;
constexpr int kMaxVisible = 20000;

QString hexAddress(quint64 value, int digits)
{
    return QString("0x") + QString::number(value, 16).rightJustified(digits, '0').toUpper();
}

} // namespace

DisasmTab::DisasmTab(QWidget* parent) : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(6, 6, 6, 6);
    layout->setSpacing(6);

    auto* bar = new QHBoxLayout;
    rip_ = new QLabel("rip: --", this);
    rip_->setObjectName("monoLabel");
    bar->addWidget(rip_);

    filter_ = new QLineEdit(this);
    filter_->setPlaceholderText("Filter instructions (mnemonic, operand, address)...");
    filter_->setClearButtonEnabled(true);
    connect(filter_, &QLineEdit::textChanged, this, &DisasmTab::scheduleRebuild);
    bar->addWidget(filter_, 1);

    auto* gotoRip = new QPushButton("Go to RIP", this);
    connect(gotoRip, &QPushButton::clicked, this, &DisasmTab::goToRip);
    bar->addWidget(gotoRip);

    auto* clear = new QPushButton("Clear", this);
    connect(clear, &QPushButton::clicked, this, &DisasmTab::clearAll);
    bar->addWidget(clear);

    status_ = new QLabel("0 instructions", this);
    status_->setObjectName("hintLabel");
    bar->addWidget(status_);

    layout->addLayout(bar);

    view_ = new QPlainTextEdit(this);
    view_->setReadOnly(true);
    view_->setMaximumBlockCount(kMaxVisible);
    // Read-only log views must not accumulate undo history: Qt keeps removed
    // blocks alive in the undo stack and grows without bound at high trace rates.
    view_->setUndoRedoEnabled(false);
    view_->setLineWrapMode(QPlainTextEdit::NoWrap);
    view_->setObjectName("monoView");
    view_->setToolTip("Double-click a line to toggle a breakpoint on its address.");
    view_->installEventFilter(this);
    connect(view_, &QPlainTextEdit::cursorPositionChanged, this, [this] {
        QTextCursor cursor = view_->textCursor();
        quint64 addr = addressAtBlock(cursor.blockNumber());
        if (addr)
            rip_->setToolTip(QString("cursor: %1 - double-click to toggle a breakpoint")
                                 .arg(hexAddress(addr, addressDigits_)));
    });
    view_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(view_, &QPlainTextEdit::customContextMenuRequested, this, [this](const QPoint& pos) {
        int block = view_->cursorForPosition(pos).blockNumber();
        quint64 addr = addressAtBlock(block);
        QMenu menu(view_);
        QAction* toggle = menu.addAction("Toggle breakpoint");
        toggle->setEnabled(addr != 0);
        QAction* copyLine = menu.addAction("Copy line");
        QAction* copyAddr = menu.addAction("Copy address");
        copyAddr->setEnabled(addr != 0);
        QAction* chosen = menu.exec(view_->viewport()->mapToGlobal(pos));
        if (!chosen) return;
        if (chosen == toggle) {
            if (addr) emit breakpointToggled(addr);
        } else if (chosen == copyLine) {
            QGuiApplication::clipboard()->setText(
                view_->cursorForPosition(pos).block().text());
        } else if (chosen == copyAddr) {
            QGuiApplication::clipboard()->setText(hexAddress(addr, addressDigits_));
        }
    });
    layout->addWidget(view_, 1);
}

bool DisasmTab::eventFilter(QObject* watched, QEvent* event)
{
    if (watched == view_ && event->type() == QEvent::MouseButtonDblClick) {
        auto* mouse = static_cast<QMouseEvent*>(event);
        if (mouse->button() == Qt::LeftButton) {
            QTextCursor cursor = view_->cursorForPosition(mouse->position().toPoint());
            quint64 addr = addressAtBlock(cursor.blockNumber());
            if (addr) {
                emit breakpointToggled(addr);
                return true;
            }
        }
    }
    return QWidget::eventFilter(watched, event);
}

QString DisasmTab::formatRecord(const TraceRecord& record) const
{
    const QString marker = breakpoints_.contains(record.rip) ? QStringLiteral("\u25CF") : " ";
    return QString("%1 %2  %3").arg(marker, hexAddress(record.rip, addressDigits_), record.text);
}

void DisasmTab::addRecords(const QVector<TraceRecord>& records)
{
    if (records.isEmpty()) return;
    for (const TraceRecord& record : records) records_.push_back(record);
    if (records_.size() > kMaxRecords)
        records_.remove(0, records_.size() - kMaxRecords);

    if (!filter_->text().isEmpty()) {
        scheduleRebuild();
        return;
    }

    auto* sb = view_->verticalScrollBar();
    const bool atBottom = sb->value() >= sb->maximum() - 4;
    QString chunk;
    chunk.reserve(records.size() * 72);
    for (const TraceRecord& record : records) {
        chunk += formatRecord(record);
        chunk += '\n';
    }
    view_->moveCursor(QTextCursor::End);
    view_->insertPlainText(chunk);
    if (atBottom) sb->setValue(sb->maximum());
    status_->setText(QString("%1 instructions").arg(records_.size()));
}

void DisasmTab::clearAll()
{
    records_.clear();
    view_->clear();
    status_->setText("0 instructions");
}

void DisasmTab::setRip(quint64 rip)
{
    currentRip_ = rip;
    rip_->setText("rip: " + hexAddress(rip, addressDigits_));
}

void DisasmTab::setIs64(bool is64)
{
    const int digits = is64 ? 16 : 8;
    if (addressDigits_ == digits) return;
    addressDigits_ = digits;
    rip_->setText("rip: " + hexAddress(currentRip_, addressDigits_));
    scheduleRebuild();
}

void DisasmTab::setBreakpoints(const QSet<quint64>& breakpoints)
{
    breakpoints_ = breakpoints;
    scheduleRebuild();
}

QString DisasmTab::filterText() const
{
    return filter_->text();
}

void DisasmTab::setFilterText(const QString& text)
{
    filter_->setText(text);
}

void DisasmTab::scheduleRebuild()
{
    if (rebuildQueued_) return;
    rebuildQueued_ = true;
    QTimer::singleShot(150, this, [this] {
        rebuildQueued_ = false;
        rebuild();
    });
}

void DisasmTab::rebuild()
{
    const QString needle = filter_->text();
    auto* sb = view_->verticalScrollBar();
    const bool atBottom = sb->value() >= sb->maximum() - 4;
    view_->setUpdatesEnabled(false);
    view_->clear();

    QString chunk;
    chunk.reserve(std::min<int>(records_.size(), kMaxVisible) * 72);
    int shown = 0;
    for (const TraceRecord& record : records_) {
        if (shown >= kMaxVisible) break;
        const QString line = formatRecord(record);
        if (!needle.isEmpty() && !line.contains(needle, Qt::CaseInsensitive)) continue;
        chunk += line;
        chunk += '\n';
        shown++;
    }
    view_->setPlainText(chunk);
    view_->setUpdatesEnabled(true);
    status_->setText(needle.isEmpty()
                         ? QString("%1 instructions · %2 breakpoints")
                               .arg(records_.size())
                               .arg(breakpoints_.size())
                         : QString("%1 of %2 shown · %3 breakpoints")
                               .arg(shown)
                               .arg(records_.size())
                               .arg(breakpoints_.size()));
    if (atBottom) sb->setValue(sb->maximum());
}

void DisasmTab::goToRip()
{
    if (!currentRip_) return;
    const QString needle = hexAddress(currentRip_, addressDigits_);
    QTextCursor cursor(view_->document()->lastBlock());
    for (int i = 0; i < kMaxVisible && cursor.block().isValid(); i++) {
        if (cursor.block().text().contains(needle, Qt::CaseSensitive)) {
            view_->setTextCursor(cursor);
            view_->centerCursor();
            return;
        }
        if (!cursor.movePosition(QTextCursor::PreviousBlock)) break;
    }
}

quint64 DisasmTab::addressAtBlock(int blockNumber) const
{
    const QTextBlock block = view_->document()->findBlockByNumber(blockNumber);
    if (!block.isValid()) return 0;
    const QString text = block.text().trimmed();
    const int marker = text.indexOf("0x");
    if (marker < 0 || marker + 2 + addressDigits_ > text.size()) return 0;
    bool ok = false;
    const quint64 addr = text.mid(marker + 2, addressDigits_).toULongLong(&ok, 16);
    return ok ? addr : 0;
}
