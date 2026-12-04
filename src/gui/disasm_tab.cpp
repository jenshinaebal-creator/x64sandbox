#include "gui/disasm_tab.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QTextCursor>
#include <QVBoxLayout>

DisasmTab::DisasmTab(QWidget* parent) : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(6, 6, 6, 6);

    auto* bar = new QHBoxLayout;
    rip_ = new QLabel("rip: --", this);
    rip_->setObjectName("monoLabel");
    bar->addWidget(rip_);
    bar->addStretch();
    auto* clear = new QPushButton("Clear", this);
    connect(clear, &QPushButton::clicked, this, &DisasmTab::clearAll);
    bar->addWidget(clear);
    layout->addLayout(bar);

    view_ = new QPlainTextEdit(this);
    view_->setReadOnly(true);
    view_->setMaximumBlockCount(20000);
    view_->setLineWrapMode(QPlainTextEdit::NoWrap);
    view_->setObjectName("monoView");
    layout->addWidget(view_);
}

void DisasmTab::addRecords(const QVector<TraceRecord>& records)
{
    if (records.isEmpty()) return;
    auto* sb = view_->verticalScrollBar();
    bool atBottom = sb->value() >= sb->maximum() - 4;
    QString chunk;
    chunk.reserve(records.size() * 64);
    for (const auto& r : records) {
        QByteArray addr = QByteArray::number(r.rip, 16).rightJustified(16, '0').toUpper();
        chunk += "0x" + QString::fromLatin1(addr) + "  " + r.text + "\n";
    }
    view_->moveCursor(QTextCursor::End);
    view_->insertPlainText(chunk);
    if (atBottom) sb->setValue(sb->maximum());
}

void DisasmTab::clearAll()
{
    view_->clear();
}

void DisasmTab::setRip(quint64 rip)
{
    rip_->setText(QString("rip: 0x%1").arg(QString::number(rip, 16).rightJustified(16, '0').toUpper()));
}
