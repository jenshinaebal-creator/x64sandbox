#include "gui/registers_tab.h"

#include <QFont>
#include <QHeaderView>
#include <QLabel>
#include <QTableWidget>
#include <QVBoxLayout>

RegistersTab::RegistersTab(QWidget* parent) : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(6, 6, 6, 6);

    auto* top = new QLabel(this);
    top->setText("CPU state (Windows x64 fastcall)");
    top->setObjectName("sectionLabel");
    title_ = top;
    layout->addWidget(top);

    table_ = new QTableWidget(this);
    table_->setColumnCount(2);
    table_->setHorizontalHeaderLabels({"Register", "Value"});
    table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    table_->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    table_->verticalHeader()->setDefaultSectionSize(21);
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setShowGrid(true);
    table_->setObjectName("monoTable");
    layout->addWidget(table_, 1);

    flags_ = new QLabel(this);
    flags_->setObjectName("monoLabel");
    layout->addWidget(flags_);

    threads_ = new QLabel(this);
    threads_->setObjectName("monoLabel");
    threads_->setWordWrap(true);
    layout->addWidget(threads_);
}

void RegistersTab::updateSnapshot(const SnapshotData& snap)
{
    if (title_) {
        title_->setText(snap.is64 ? "CPU state (Windows x64 fastcall)"
                                  : "CPU state (Windows x86 stdcall)");
    }
    int rows = snap.regNames.size();
    if (table_->rowCount() != rows) {
        table_->setRowCount(rows);
        for (int i = 0; i < rows; i++) {
            auto* name = new QTableWidgetItem(snap.regNames[i]);
            auto* value = new QTableWidgetItem;
            QFont f("DejaVu Sans Mono", 10);
            name->setFont(f);
            value->setFont(f);
            table_->setItem(i, 0, name);
            table_->setItem(i, 1, value);
        }
    }
    for (int i = 0; i < rows && i < table_->rowCount(); i++) {
        if (auto* item = table_->item(i, 1))
            item->setText(snap.regValues.value(i));
    }
    flags_->setText(snap.flagsText);
    QString t = QString("threads=%1   tick=%2 ms")
                    .arg(snap.threadCount)
                    .arg(snap.tickMs);
    threads_->setText(t + "\n" + snap.threadSummary.join("\n"));
    (void)populatedRows_;
}
