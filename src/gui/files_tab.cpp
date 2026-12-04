#include "gui/files_tab.h"

#include <QFileDialog>
#include <QFont>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSplitter>
#include <QTableWidget>
#include <QVBoxLayout>

FilesTab::FilesTab(QWidget* parent) : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(6, 6, 6, 6);

    auto* bar = new QHBoxLayout;
    auto* refresh = new QPushButton("Refresh", this);
    auto* newFile = new QPushButton("New file", this);
    auto* newDir = new QPushButton("New folder", this);
    auto* del = new QPushButton("Delete", this);
    bar->addWidget(refresh);
    bar->addWidget(newFile);
    bar->addWidget(newDir);
    bar->addWidget(del);
    bar->addStretch();
    status_ = new QLabel("Sandbox filesystem C:\\", this);
    status_->setObjectName("hintLabel");
    bar->addWidget(status_);
    layout->addLayout(bar);

    connect(refresh, &QPushButton::clicked, this, &FilesTab::refreshRequested);
    connect(newFile, &QPushButton::clicked, this, [this] {
        bool ok = false;
        QString p = QInputDialog::getText(this, "New sandbox file", "Path:",
                                          QLineEdit::Normal,
                                          "C:\\Users\\david\\Desktop\\new.txt", &ok);
        if (ok && !p.trimmed().isEmpty()) {
            currentPath_ = p;
            editor_->setPlainText("");
            emit saveRequested(p, QByteArray());
        }
    });
    connect(newDir, &QPushButton::clicked, this, [this] {
        bool ok = false;
        QString p = QInputDialog::getText(this, "New sandbox folder", "Path:",
                                          QLineEdit::Normal,
                                          "C:\\Users\\david\\Desktop\\newdir", &ok);
        if (ok && !p.trimmed().isEmpty()) emit mkdirRequested(p);
    });
    connect(del, &QPushButton::clicked, this, [this] {
        auto items = table_->selectedItems();
        if (items.isEmpty()) return;
        QString p = table_->item(items.first()->row(), 0)->text();
        if (QMessageBox::question(this, "Delete sandbox entry",
                                  "Delete " + p + "?") != QMessageBox::Yes)
            return;
        emit deleteRequested(p);
    });

    auto* splitter = new QSplitter(Qt::Vertical, this);

    table_ = new QTableWidget(this);
    table_->setColumnCount(3);
    table_->setHorizontalHeaderLabels({"Path", "Size", "Type"});
    table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    table_->verticalHeader()->setVisible(false);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setObjectName("monoTable");
    connect(table_, &QTableWidget::itemSelectionChanged, this, &FilesTab::onSelectionChanged);
    splitter->addWidget(table_);

    auto* editorPane = new QWidget(this);
    auto* el = new QVBoxLayout(editorPane);
    el->setContentsMargins(0, 0, 0, 0);
    auto* ebar = new QHBoxLayout;
    pathLabel_ = new QLabel("Select a file", this);
    pathLabel_->setObjectName("monoLabel");
    ebar->addWidget(pathLabel_, 1);
    auto* save = new QPushButton("Save", this);
    save->setObjectName("accentButton");
    connect(save, &QPushButton::clicked, this, &FilesTab::saveCurrent);
    ebar->addWidget(save);
    el->addLayout(ebar);
    editor_ = new QPlainTextEdit(this);
    editor_->setObjectName("monoView");
    editor_->setLineWrapMode(QPlainTextEdit::NoWrap);
    el->addWidget(editor_);
    splitter->addWidget(editorPane);
    splitter->setStretchFactor(0, 2);
    splitter->setStretchFactor(1, 3);
    layout->addWidget(splitter, 1);
}

void FilesTab::setFiles(const QVector<FileEntry>& files)
{
    QString selected;
    if (auto* cur = table_->currentItem())
        selected = table_->item(cur->row(), 0) ? table_->item(cur->row(), 0)->text() : QString();
    QSignalBlocker block(table_);
    table_->setRowCount(0);
    for (const auto& f : files) {
        int row = table_->rowCount();
        table_->insertRow(row);
        auto* p = new QTableWidgetItem(f.path);
        auto* s = new QTableWidgetItem(f.isDir ? "" : QString::number(f.size));
        auto* t = new QTableWidgetItem(f.isDir ? "dir" : "file");
        QFont mono("DejaVu Sans Mono", 9);
        p->setFont(mono);
        s->setFont(mono);
        t->setFont(mono);
        table_->setItem(row, 0, p);
        table_->setItem(row, 1, s);
        table_->setItem(row, 2, t);
        if (!selected.isEmpty() && f.path == selected) table_->selectRow(row);
    }
    status_->setText(QString("Sandbox filesystem: %1 entries").arg(files.size()));
}

void FilesTab::setFileContent(const QString& path, const QByteArray& data)
{
    currentPath_ = path;
    pathLabel_->setText(path + QString("  (%1 bytes)").arg(data.size()));
    loading_ = true;
    editor_->setPlainText(QString::fromLatin1(data));
    loading_ = false;
}

void FilesTab::setStatus(const QString& text)
{
    status_->setText(text);
}

void FilesTab::onSelectionChanged()
{
    auto items = table_->selectedItems();
    if (items.isEmpty()) return;
    int row = items.first()->row();
    auto* pathItem = table_->item(row, 0);
    auto* typeItem = table_->item(row, 2);
    if (!pathItem || !typeItem || typeItem->text() == "dir") {
        currentPath_.clear();
        pathLabel_->setText("Directory selected");
        editor_->clear();
        return;
    }
    emit contentRequested(pathItem->text());
}

void FilesTab::saveCurrent()
{
    if (currentPath_.isEmpty()) return;
    emit saveRequested(currentPath_, editor_->toPlainText().toLatin1());
}
