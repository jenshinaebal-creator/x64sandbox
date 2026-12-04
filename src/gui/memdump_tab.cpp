#include "gui/memdump_tab.h"

#include "gui/hexview.h"

#include <QFileDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>

MemDumpTab::MemDumpTab(QWidget* parent) : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(6, 6, 6, 6);

    auto* bar = new QHBoxLayout;
    auto* dump = new QPushButton("Dump current memory to .bin...", this);
    dump->setObjectName("accentButton");
    connect(dump, &QPushButton::clicked, this, [this] {
        QString path = QFileDialog::getSaveFileName(
            this, "Dump sandbox memory", "memory.bin",
            "Binary image (*.bin *.img *.dmp);;All files (*)");
        if (!path.isEmpty()) emit dumpRequested(path);
    });
    bar->addWidget(dump);
    auto* note = new QLabel(
        "Writes every mapped guest page plus a .json region index next to the image.", this);
    note->setObjectName("hintLabel");
    bar->addWidget(note, 1);
    layout->addLayout(bar);

    status_ = new QLabel("Memory dump: idle", this);
    status_->setObjectName("monoLabel");
    layout->addWidget(status_);

    hex_ = new HexView(this);
    connect(hex_, &HexView::readRequested, this, &MemDumpTab::readRequested);
    layout->addWidget(hex_, 1);

    setDefaultAddress(0x140000000);
}

void MemDumpTab::setDefaultAddress(quint64 addr)
{
    hex_->setDefaultAddress(addr);
}

void MemDumpTab::setMemoryRead(quint64 addr, const QByteArray& data)
{
    hex_->setData(addr, data);
}

void MemDumpTab::setDumpResult(const QString& path, bool ok, const QString& error)
{
    if (ok)
        status_->setText(QString("Wrote memory image: %1").arg(path));
    else
        status_->setText(QString("Dump failed: %1 (%2)").arg(path, error));
}

void MemDumpTab::setStatus(const QString& text)
{
    status_->setText(text);
}
