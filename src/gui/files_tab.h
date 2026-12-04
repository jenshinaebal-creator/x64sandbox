#pragma once

#include "gui/records.h"

#include <QByteArray>
#include <QString>
#include <QWidget>

class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QTableWidget;

class FilesTab : public QWidget {
    Q_OBJECT
public:
    explicit FilesTab(QWidget* parent = nullptr);
    void setFiles(const QVector<FileEntry>& files);
    void setFileContent(const QString& path, const QByteArray& data);
    void setStatus(const QString& text);

signals:
    void refreshRequested();
    void contentRequested(const QString& path);
    void saveRequested(const QString& path, const QByteArray& data);
    void deleteRequested(const QString& path);
    void mkdirRequested(const QString& path);

private:
    void onSelectionChanged();
    void saveCurrent();

    QTableWidget* table_ = nullptr;
    QPlainTextEdit* editor_ = nullptr;
    QLabel* pathLabel_ = nullptr;
    QLabel* status_ = nullptr;
    QString currentPath_;
    bool loading_ = false;
};
