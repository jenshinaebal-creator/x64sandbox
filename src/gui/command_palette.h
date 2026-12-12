#pragma once

#include <QDialog>
#include <QString>
#include <QVector>

class QEvent;
class QKeyEvent;
class QLineEdit;
class QListWidget;

struct PaletteCommand {
    QString title;
    QString subtitle;
    QString shortcut;
};

class CommandPalette : public QDialog {
    Q_OBJECT
public:
    explicit CommandPalette(QWidget* parent = nullptr);

    void setCommands(const QVector<PaletteCommand>& commands);
    void openPalette();

signals:
    void commandChosen(int index);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;
    void keyPressEvent(QKeyEvent* event) override;

private:
    void refreshResults();
    void addCommandRow(int commandIndex);
    void addPlaceholderRow();
    void moveSelection(int delta);
    void activateRow(int row);
    void updateRowHighlight();
    void centerOnParent();

    QLineEdit* search_ = nullptr;
    QListWidget* results_ = nullptr;
    QVector<PaletteCommand> commands_;
    bool repopulating_ = false;
};
