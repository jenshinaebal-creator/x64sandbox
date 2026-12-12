#include "gui/apicalls_tab.h"

#include <QAction>
#include <QClipboard>
#include <QColor>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFont>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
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
    auto* clear = new QLabel("Right-click a row to copy or dump its arguments.", this);
    clear->setObjectName("hintLabel");
    bar->addWidget(clear);
    status_ = new QLabel(QString(), this);
    status_->setObjectName("hintLabel");
    bar->addWidget(status_);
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
    table_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(table_, &QTableWidget::customContextMenuRequested, this,
            &ApiCallsTab::showContextMenu);
    layout->addWidget(table_, 1);
}

void ApiCallsTab::setArgProvider(std::function<QVector<ApiArgView>(quint64)> provider)
{
    argProvider_ = std::move(provider);
}

void ApiCallsTab::setDumpResult(const QString& path, bool ok, const QString& error)
{
    if (!status_) return;
    if (ok) {
        status_->setText("dumped " + QFileInfo(path).fileName() + " — " + error);
        status_->setStyleSheet("color:#98c379;");
    } else {
        status_->setText("dump failed: " + error);
        status_->setStyleSheet("color:#e06c75;");
    }
}

void ApiCallsTab::setFilterText(const QString& text)
{
    filter_->setText(text);
}

QString ApiCallsTab::rowCallText(int row) const
{
    auto* module = table_->item(row, 3);
    auto* name = table_->item(row, 4);
    auto* args = table_->item(row, 5);
    auto* ret = table_->item(row, 6);
    return QString("%1!%2 %3 -> %4")
        .arg(module ? module->text() : QString(),
             name ? name->text() : QString(),
             args ? args->text() : QString(),
             ret ? ret->text() : QString());
}

QString ApiCallsTab::rowArgsText(int row) const
{
    auto* args = table_->item(row, 5);
    return args ? args->text() : QString();
}

void ApiCallsTab::requestDump(int row, int argIndex, bool includeBinary)
{
    const quint64 seq = table_->item(row, 0)->text().toULongLong();
    const QString name = table_->item(row, 4) ? table_->item(row, 4)->text() : QString();

    QString suggested = QDir::homePath() + QString("/api_%1_%2.txt").arg(seq).arg(name);
    QString path = QFileDialog::getSaveFileName(
        this, "Dump API call", suggested, "Text report (*.txt);;All files (*)");
    if (path.isEmpty()) return;

    status_->setStyleSheet("color:#e5c07b;");
    status_->setText("dumping...");
    emit dumpRequested(seq, path, argIndex, includeBinary);
}

QMenu* ApiCallsTab::buildContextMenu(int row)
{
    if (row < 0 || !table_->item(row, 0)) return nullptr;

    const quint64 seq = table_->item(row, 0)->text().toULongLong();
    QMenu* menu = new QMenu(this);

    QAction* copyCall = menu->addAction("Copy call");
    connect(copyCall, &QAction::triggered, this, [this, row] {
        QGuiApplication::clipboard()->setText(rowCallText(row));
    });
    QAction* copyArgs = menu->addAction("Copy arguments");
    connect(copyArgs, &QAction::triggered, this, [this, row] {
        QGuiApplication::clipboard()->setText(rowArgsText(row));
    });

    menu->addSeparator();
    QAction* dumpAll = menu->addAction("Dump call + argument memory...");
    connect(dumpAll, &QAction::triggered, this, [this, row] {
        requestDump(row, -1, true);
    });
    QAction* dumpText = menu->addAction("Dump arguments as text only...");
    connect(dumpText, &QAction::triggered, this, [this, row] {
        requestDump(row, -1, false);
    });

    QVector<ApiArgView> view;
    if (argProvider_) view = argProvider_(seq);
    if (view.isEmpty()) return menu;

    menu->addSeparator();
    QMenu* perArg = menu->addMenu("Dump one argument");
    for (int i = 0; i < view.size(); i++) {
        const ApiArgView& a = view[i];
        QString label = QString("arg%1  %2  (%3)").arg(i).arg(a.name, a.kind);
        if (!a.hint.isEmpty()) label += "  " + a.hint;
        else if (a.target) label += QString("  %1, %2 bytes").arg(a.target, 0, 16).arg(a.size);
        QAction* act = perArg->addAction(label);
        act->setEnabled(a.target != 0);
        connect(act, &QAction::triggered, this, [this, row, i] {
            requestDump(row, i, true);
        });
    }
    return menu;
}

void ApiCallsTab::showContextMenu(const QPoint& pos)
{
    const int row = table_->rowAt(pos.y());
    QMenu* menu = buildContextMenu(row);
    if (!menu) return;
    menu->exec(table_->viewport()->mapToGlobal(pos));
    menu->deleteLater();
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
