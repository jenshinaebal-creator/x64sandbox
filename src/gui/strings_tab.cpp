#include "gui/strings_tab.h"

#include <QClipboard>
#include <QFont>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

StringsTab::StringsTab(QWidget* parent) : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(6, 6, 6, 6);

    auto* bar = new QHBoxLayout;
    filter_ = new QLineEdit(this);
    filter_->setPlaceholderText("Filter strings...");
    connect(filter_, &QLineEdit::textChanged, this, &StringsTab::applyFilter);
    bar->addWidget(filter_, 1);
    auto* refresh = new QPushButton("Refresh", this);
    connect(refresh, &QPushButton::clicked, this, &StringsTab::refreshRequested);
    bar->addWidget(refresh);
    count_ = new QLabel("0 strings", this);
    bar->addWidget(count_);
    layout->addLayout(bar);

    table_ = new QTableWidget(this);
    table_->setColumnCount(3);
    table_->setHorizontalHeaderLabels({"Address", "Type", "String"});
    table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setObjectName("monoTable");
    layout->addWidget(table_, 1);
}

void StringsTab::setStrings(const QVector<StringRecord>& strings)
{
    strings_ = strings;
    applyFilter();
}

void StringsTab::clearAll()
{
    strings_.clear();
    applyFilter();
}

void StringsTab::setFilterText(const QString& text)
{
    filter_->setText(text);
}

void StringsTab::applyFilter()
{
    QString needle = filter_->text();
    table_->setUpdatesEnabled(false);
    table_->setRowCount(0);
    int shown = 0;
    for (const auto& s : strings_) {
        if (!needle.isEmpty() && !s.text.contains(needle, Qt::CaseInsensitive))
            continue;
        int row = table_->rowCount();
        table_->insertRow(row);
        auto* a = new QTableWidgetItem(
            QString("0x%1").arg(s.addr, 16, 16, QChar('0')).toUpper());
        auto* t = new QTableWidgetItem(s.wide ? "UTF-16" : "ASCII");
        auto* v = new QTableWidgetItem(s.text.left(512));
        QFont f("DejaVu Sans Mono", 9);
        a->setFont(f);
        t->setFont(f);
        v->setFont(f);
        v->setToolTip(s.text.left(4096));
        table_->setItem(row, 0, a);
        table_->setItem(row, 1, t);
        table_->setItem(row, 2, v);
        if (++shown >= 6000) break;
    }
    table_->setUpdatesEnabled(true);
    count_->setText(QString("%1 strings (%2 shown)").arg(strings_.size()).arg(shown));
}
