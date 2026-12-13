#pragma once

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QPointer>
#include <QString>

#include <functional>

class QTcpServer;
class QTcpSocket;
class EmulatorWorker;

QJsonArray mcpToolDefinitions();

// Handles one JSON-RPC message. Returns false for notifications (no reply).
bool mcpHandleRpc(const QJsonObject& request,
                  const std::function<QJsonObject(const QString&, const QJsonObject&)>& callTool,
                  QJsonObject& response);

class McpServer : public QObject {
    Q_OBJECT
public:
    explicit McpServer(EmulatorWorker* worker, QObject* guiBridge = nullptr,
                       QObject* parent = nullptr);
    ~McpServer() override;

public slots:
    void start(quint16 port = 8765);
    void stop();

signals:
    void logMessage(const QString& level, const QString& text);
    void listening(quint16 port);
    void listenFailed(const QString& error);

private slots:
    void onNewConnection();
    void onReadyRead();
    void onDisconnected();

private:
    struct Connection {
        QByteArray buffer;
        QByteArray method;
        QByteArray path;
        bool headersComplete = false;
        int contentLength = 0;
    };

    void processRequest(QTcpSocket* socket);
    void respond(QTcpSocket* socket, int status, const QByteArray& body,
                 const char* contentType = "application/json",
                 bool notification = false);
    QJsonObject callTool(const QString& name, const QJsonObject& arguments);

    EmulatorWorker* worker_ = nullptr;
    QPointer<QObject> guiBridge_;
    QTcpServer* server_ = nullptr;
    QHash<QTcpSocket*, Connection> connections_;
};
