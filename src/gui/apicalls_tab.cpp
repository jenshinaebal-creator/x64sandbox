#include "gui/apicalls_tab.h"

#include <QClipboard>
#include <QColor>
#include <QFont>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

ApiCallsTab::ApiCallsTab(QWidget* parent) : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(6, 6, 6, 6);

    auto* bar = new QHBoxLayout;
    filter_ = new QLineEdit(this);
    filter_->setPlaceholderText("Filter by API, module, argument or return value...");
    connect(filter_, &QLineEdit::textChanged, this, [this] {
        if (rebuildQueued_) return;
        rebuildQueued_ = true;
        QTimer::singleShot(120, this, [this] {
            rebuildQueued_ = false;
            rebuild();
        });
    });
    bar->addWidget(filter_, 1);
    auto* clear = new QLabel("Double-click a row to copy it.", this);
    clear->setObjectName("hintLabel");
    bar->addWidget(clear);
    count_ = new QLabel("0 calls", this);
    bar->addWidget(count_);
    layout->addLayout(bar);

    table_ = new QTableWidget(this);
    table_->setColumnCount(7);
    table_->setHorizontalHeaderLabels({"#", "Tick", "TID", "Module", "API", "Arguments", "Return"});
    table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(5, QHeaderView::Stretch);
    table_->horizontalHeader()->setSectionResizeMode(6, QHeaderView::ResizeToContents);
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setWordWrap(false);
    table_->setObjectName("monoTable");
    connect(table_, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
        auto* item = table_->item(row, 5);
        if (!item) return;
        QString line = QString("%1!%2 %3 -> %4")
                           .arg(table_->item(row, 3)->text(),
                                table_->item(row, 4)->text(),
                                item->text(),
                                table_->item(row, 6)->text());
        QGuiApplication::clipboard()->setText(line);
    });
    layout->addWidget(table_, 1);
}

bool ApiCallsTab::matches(const ApiRecord& r) const
{
    QString f = filter_->text();
    if (f.isEmpty()) return true;
    return r.module.contains(f, Qt::CaseInsensitive) ||
           r.name.contains(f, Qt::CaseInsensitive) ||
           r.args.contains(f, Qt::CaseInsensitive) ||
           r.result.contains(f, Qt::CaseInsensitive);
}

void ApiCallsTab::addRecords(const QVector<ApiRecord>& records)
{
    if (records.isEmpty()) return;
    for (const auto& r : records) records_.push_back(r);
    if (records_.size() > 60000)
        records_.erase(records_.begin(), records_.begin() + 30000);

    bool filtering = !filter_->text().isEmpty();
    if (filtering) {
        rebuild();
        return;
    }

    table_->setUpdatesEnabled(false);
    QFont mono("DejaVu Sans Mono", 9);
    for (const auto& r : records) {
        int row = table_->rowCount();
        table_->insertRow(row);
        auto mk = [&](const QString& s) {
            auto* it = new QTableWidgetItem(s);
            it->setFont(mono);
            return it;
        };
        table_->setItem(row, 0, mk(QString::number(r.seq)));
        table_->setItem(row, 1, mk(QString::number(r.tick)));
        table_->setItem(row, 2, mk(QString::number(r.tid)));
        table_->setItem(row, 3, mk(r.module));
        table_->setItem(row, 4, mk(r.name));
        auto* args = mk(r.args);
        args->setToolTip(r.args);
        table_->setItem(row, 5, args);
        auto* ret = mk(r.result);
        if (r.unimplemented) {
            for (int c = 0; c < 7; c++)
                if (auto* item = table_->item(row, c)) item->setForeground(QColor("#7c8494"));
        }
        table_->setItem(row, 6, ret);
    }
    while (table_->rowCount() > 25000) table_->removeRow(0);
    table_->setUpdatesEnabled(true);
    count_->setText(QString("%1 calls").arg(records_.size()));
    table_->scrollToBottom();
}

void ApiCallsTab::rebuild()
{
    table_->setUpdatesEnabled(false);
    table_->setRowCount(0);
    QFont mono("DejaVu Sans Mono", 9);
    int shown = 0;
    for (const auto& r : records_) {
        if (!matches(r)) continue;
        int row = table_->rowCount();
        table_->insertRow(row);
        auto mk = [&](const QString& s) {
            auto* it = new QTableWidgetItem(s);
            it->setFont(mono);
            return it;
        };
        table_->setItem(row, 0, mk(QString::number(r.seq)));
        table_->setItem(row, 1, mk(QString::number(r.tick)));
        table_->setItem(row, 2, mk(QString::number(r.tid)));
        table_->setItem(row, 3, mk(r.module));
        table_->setItem(row, 4, mk(r.name));
        auto* args = mk(r.args);
        args->setToolTip(r.args);
        table_->setItem(row, 5, args);
        auto* ret = mk(r.result);
        if (r.unimplemented) {
            for (int c = 0; c < 7; c++)
                if (auto* item = table_->item(row, c)) item->setForeground(QColor("#7c8494"));
        }
        table_->setItem(row, 6, ret);
        if (++shown >= 8000) break;
    }
    table_->setUpdatesEnabled(true);
    count_->setText(QString("%1 calls (%2 shown)").arg(records_.size()).arg(shown));
}

void ApiCallsTab::clearAll()
{
    records_.clear();
    table_->setRowCount(0);
    count_->setText("0 calls");
}
