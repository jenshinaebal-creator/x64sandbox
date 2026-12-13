#include "mcp/mcp_server.h"

#include "gui/machine_worker.h"

#include <QHostAddress>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QJsonValue>
#include <QMetaObject>
#include <QSet>
#include <utility>
#include <QTcpServer>
#include <QTcpSocket>

namespace {

QJsonObject mcpError(const QString& text)
{
    return QJsonObject{{"ok", false}, {"error", text}};
}

QJsonObject prop(const char* type, const char* desc)
{
    return QJsonObject{{"type", type}, {"description", desc}};
}

QJsonObject schema(QJsonObject properties, QJsonArray required)
{
    return QJsonObject{{"type", "object"},
                       {"properties", properties},
                       {"required", required}};
}

QJsonObject tool(const char* name, const char* description, QJsonObject properties,
                 QJsonArray required = {})
{
    return QJsonObject{{"name", name},
                       {"description", description},
                       {"inputSchema", schema(std::move(properties), std::move(required))}};
}

} // namespace

QJsonArray mcpToolDefinitions()
{
    QJsonArray tools;
    tools.append(tool("load_sample", "Load and map a Windows x64 PE sample into the emulator.",
                      {{"path", prop("string", "Host path to the .exe")}}, {"path"}));
    tools.append(tool("state", "Full machine state: registers, flags, threads, RIP, errors.",
                      {}));
    tools.append(tool("registers", "Register and flag state.", {}));
    tools.append(tool("run", "Resume execution in the background.", {}));
    tools.append(tool("pause", "Pause execution.", {}));
    tools.append(tool("step",
                      "Execute a number of instructions while paused.",
                      {{"count", prop("integer", "Instruction budget (default 1)")}}));
    QJsonObject breakpointList = prop("array", "Addresses as hex strings or numbers");
    breakpointList["items"] = QJsonObject{{"type", "string"}};
    tools.append(tool("breakpoints", "List armed debugger breakpoints.", {}));
    tools.append(tool("set_breakpoints",
                      "Replace the breakpoint set. Execution pauses before the "
                      "instruction at each armed address.",
                      {{"addresses", breakpointList}}, {"addresses"}));
    tools.append(tool("run_until",
                      "Run until RIP reaches an address or the instruction budget expires.",
                      {{"address", prop("string", "Target address, e.g. 0x140001000")},
                       {"max_instructions", prop("integer", "Budget (default 5000000)")}},
                      {"address"}));
    tools.append(tool("read_memory", "Read guest memory.",
                      {{"address", prop("string", "Guest virtual address")},
                       {"size", prop("integer", "Bytes to read (max 1 MiB)")}},
                      {"address"}));
    tools.append(tool("write_memory", "Write bytes into guest memory.",
                      {{"address", prop("string", "Guest virtual address")},
                       {"hex", prop("string", "Hex bytes, no spaces required")}},
                      {"address", "hex"}));
    tools.append(tool("memory_map", "List guest allocations and protections.", {}));
    tools.append(tool("modules", "List PE modules, bases, sizes and export counts.", {}));
    tools.append(tool("strings",
                      "Scan mapped guest memory for ASCII and UTF-16 strings.",
                      {{"limit", prop("integer", "Max strings")},
                       {"filter", prop("string", "Optional substring filter")}}));
    tools.append(tool("api_calls",
                      "Read logged Win32/NT API calls with plaintext arguments.",
                      {{"limit", prop("integer", "Max calls")},
                       {"filter", prop("string", "Optional substring filter")}}));
    tools.append(tool("api_call_args",
                      "Resolved arguments of one logged API call: name, kind, raw "
                      "value, pointer target and size.",
                      {{"seq", prop("integer", "Sequence number from api_calls")}},
                      {"seq"}));
    tools.append(tool("dump_api_call",
                      "Dump one logged API call: argument list, resolved pointers and "
                      "hex previews. Writes a .txt report plus one .bin per pointer.",
                      {{"seq", prop("integer", "Sequence number from api_calls")},
                       {"path", prop("string", "Host output .txt path")},
                       {"arg_index", prop("integer", "Dump only this argument (-1 = all)")},
                       {"include_binary", prop("boolean", "Also write .bin files (default true)")}},
                      {"seq", "path"}));
    tools.append(tool("disassembly", "Recent executed instruction trace (dynamic, not static).",
                      {{"limit", prop("integer", "Max instructions")}}));
    tools.append(tool("static_functions",
                      "List statically discovered functions from the loaded image, with "
                      "Ghidra/export names, addresses, sizes, xref counts and prototypes.",
                      {{"filter", prop("string", "Substring filter over name/address/signature")},
                       {"limit", prop("integer", "Max functions (default 500)")},
                       {"offset", prop("integer", "Skip this many matches")}}));
    tools.append(tool("static_disassembly",
                      "IDA-style static listing with resolved call comments such as "
                      "'call 0x... ; Kernel32!WriteFile', string annotations and labels. "
                      "Address defaults to the entry point; function accepts a symbol name.",
                      {{"address", prop("string", "Guest virtual address (hex)")},
                       {"function", prop("string", "Function name or substring")},
                       {"limit", prop("integer", "Max instructions (default 200, max 5000)")},
                       {"offset", prop("integer", "Skip this many instructions")}}));
    tools.append(tool("xrefs",
                      "Callers, callees and imported APIs referenced by one function.",
                      {{"address", prop("string", "Guest virtual address (hex)")},
                       {"function", prop("string", "Function name or substring")}}));
    tools.append(tool("imports",
                      "List PE import slots with module!name, IAT address and the jmp thunks "
                      "that reference each slot.",
                      {{"filter", prop("string", "Substring filter over module/name")},
                       {"limit", prop("integer", "Max imports (default 500)")}}));
    tools.append(tool("decompile_function",
                      "Decompile one function with the Ghidra decompiler running in the GUI. "
                      "The first call may wait for Ghidra analysis (typically 20-60s).",
                      {{"address", prop("string", "Guest virtual address (hex)")},
                       {"function", prop("string", "Function name or substring")},
                       {"refresh", prop("boolean", "Ignore the cached decompilation")},
                       {"timeout_ms", prop("integer", "Total wait budget (default 120000)")}}));
    tools.append(tool("list_files", "List the virtual sandbox filesystem.", {}));
    tools.append(tool("read_file", "Read a sandbox file (returns base64 and text).",
                      {{"path", prop("string", "Windows path inside the sandbox")}},
                      {"path"}));
    tools.append(tool("write_file", "Create or replace a sandbox file.",
                      {{"path", prop("string", "Windows path inside the sandbox")},
                       {"text", prop("string", "UTF-8 contents")},
                       {"base64", prop("string", "Base64 contents (overrides text)")}},
                      {"path"}));
    tools.append(tool("delete_file", "Delete a sandbox file or empty directory.",
                      {{"path", prop("string", "Windows path inside the sandbox")}},
                      {"path"}));
    tools.append(tool("dump_memory", "Dump all mapped guest memory to a .bin image + .json index.",
                      {{"path", prop("string", "Host output path")}}, {"path"}));
    tools.append(tool("dump_all_json",
                      "Write the complete analysis state to one JSON file: sample hashes, "
                      "registers, threads, modules, PE headers/imports/exports, memory map, "
                      "strings, all API calls, trace, sandbox files, registry, handles, "
                      "breakpoints and console log.",
                      {{"path", prop("string", "Host output .json path")},
                       {"include_memory", prop("boolean", "Include base64 bytes per memory region (default false)")}},
                      {"path"}));
    tools.append(tool("set_register", "Set a guest register (GPR, RIP, RFLAGS, segment bases).",
                      {{"name", prop("string", "Register name, e.g. rax or rip")},
                       {"value", prop("string", "Numeric value, e.g. 0x401000")}},
                      {"name", "value"}));
    tools.append(tool("allocate_memory", "Allocate guest memory (VirtualAlloc-like).",
                      {{"size", prop("integer", "Bytes")},
                       {"executable", prop("boolean", "Map RWX instead of RW")}},
                      {"size"}));
    tools.append(tool("protect_memory", "Change guest page protections.",
                      {{"address", prop("string", "Guest address")},
                       {"size", prop("integer", "Bytes")},
                       {"protect", prop("string", "r, rw, rx, rwx or none")}},
                      {"address"}));
    tools.append(tool("create_thread", "Create a guest thread at a code address.",
                      {{"start", prop("string", "Thread start routine")},
                       {"parameter", prop("string", "Thread parameter")},
                       {"stack_size", prop("integer", "Stack size in bytes")}},
                      {"start"}));
    tools.append(tool("console_log", "Read the emulator console log buffer.",
                      {{"limit", prop("integer", "Max lines")},
                       {"filter", prop("string", "Optional substring filter")}}));
    tools.append(tool("write_lua",
                      "Write a Lua mod under <program_dir>/luas and load it now.",
                      {{"path", prop("string", "Relative file name, default <name>.lua")},
                       {"name", prop("string", "Mod name used for reload")},
                       {"source", prop("string", "Lua source text")},
                       {"reload", prop("boolean", "Reload after writing (default true)")}},
                      QJsonArray{"name", "source"}));
    tools.append(tool("load_lua", "Load a Lua mod by name or from inline source.",
                      {{"name", prop("string", "Mod name; also the file stem")},
                       {"source", prop("string", "Inline Lua source; overrides the file")}},
                      {"name"}));
    tools.append(tool("list_mods", "List loaded Lua mods and the luas directory.", {}));
    tools.append(tool("mod_status", "Mod host state: directory, loaded names, hook activity.", {}));
    tools.append(tool("reload_mod", "Re-run a loaded Lua mod by name.",
                      {{"name", prop("string", "Mod name")}}, {"name"}));
    return tools;
}

bool mcpHandleRpc(const QJsonObject& request,
                  const std::function<QJsonObject(const QString&, const QJsonObject&)>& callTool,
                  QJsonObject& response)
{
    QJsonValue id = request.value("id");
    bool notification = !request.contains("id");
    QString method = request.value("method").toString();
    response = QJsonObject();
    response["jsonrpc"] = "2.0";

    auto ok = [&](QJsonObject result) {
        response["id"] = id;
        response["result"] = result;
    };
    auto fail = [&](int code, const QString& message) {
        response["id"] = id;
        response["error"] = QJsonObject{{"code", code}, {"message", message}};
    };

    if (method == "initialize") {
        QJsonObject params = request.value("params").toObject();
        QString protocol = params.value("protocolVersion").toString();
        if (protocol.isEmpty()) protocol = "2025-06-18";
        ok(QJsonObject{
            {"protocolVersion", protocol},
            {"capabilities", QJsonObject{{"tools", QJsonObject{{"listChanged", false}}}}},
            {"serverInfo", QJsonObject{{"name", "x64sandbox"}, {"version", "2.0"}}},
            {"instructions",
             "Windows x64 malware analysis sandbox. Use state, api_calls, disassembly "
             "(executed trace), static_functions, static_disassembly and decompile_function "
             "to inspect the sample; read_memory and the file tools drive the guest."}});
        return true;
    }
    if (method == "ping") {
        ok(QJsonObject());
        return true;
    }
    if (method == "tools/list") {
        ok(QJsonObject{{"tools", mcpToolDefinitions()}});
        return true;
    }
    if (method == "tools/call") {
        QJsonObject params = request.value("params").toObject();
        QString name = params.value("name").toString();
        QJsonObject args = params.value("arguments").toObject();
        if (name.isEmpty()) {
            fail(-32602, "missing tool name");
            return true;
        }
        QJsonObject result = callTool(name, args);
        bool isError = !result.value("ok").toBool(true);
        QString text;
        if (isError) text = result.value("error").toString("tool failed");
        else text = QString::fromUtf8(QJsonDocument(result).toJson(QJsonDocument::Indented));
        QJsonObject toolResult{
            {"content", QJsonArray{QJsonObject{{"type", "text"}, {"text", text}}}},
            {"isError", isError},
            {"structuredContent", result}};
        ok(toolResult);
        return true;
    }
    if (method.startsWith("notifications/")) {
        return false;
    }
    if (notification) return false;
    fail(-32601, "method not found: " + method);
    return true;
}

McpServer::McpServer(EmulatorWorker* worker, QObject* guiBridge, QObject* parent)
    : QObject(parent), worker_(worker), guiBridge_(guiBridge)
{
}

McpServer::~McpServer()
{
    stop();
}

void McpServer::start(quint16 port)
{
    if (server_) return;
    server_ = new QTcpServer(this);
    connect(server_, &QTcpServer::newConnection, this, &McpServer::onNewConnection);
    bool bound = false;
    quint16 chosen = port;
    for (quint16 p = port; p < (quint16)(port + 20); p++) {
        if (server_->listen(QHostAddress::LocalHost, p)) {
            chosen = server_->serverPort();
            bound = true;
            break;
        }
    }
    if (!bound) {
        QString e = server_->errorString();
        delete server_;
        server_ = nullptr;
        emit listenFailed(e);
        emit logMessage("error", "MCP listen failed: " + e);
        return;
    }
    emit listening(chosen);
    emit logMessage("mcp", QString("MCP server listening on http://127.0.0.1:%1/mcp")
                               .arg(chosen));
}

void McpServer::stop()
{
    if (!server_) return;
    server_->close();
    for (auto* s : connections_.keys()) {
        s->disconnectFromHost();
        s->deleteLater();
    }
    connections_.clear();
    delete server_;
    server_ = nullptr;
}

void McpServer::onNewConnection()
{
    while (server_ && server_->hasPendingConnections()) {
        QTcpSocket* socket = server_->nextPendingConnection();
        connections_.insert(socket, Connection{});
        connect(socket, &QTcpSocket::readyRead, this, &McpServer::onReadyRead);
        connect(socket, &QTcpSocket::disconnected, this, &McpServer::onDisconnected);
        emit logMessage("mcp", QString("MCP client connected: %1:%2")
                                   .arg(socket->peerAddress().toString())
                                   .arg(socket->peerPort()));
    }
}

void McpServer::onDisconnected()
{
    auto* socket = qobject_cast<QTcpSocket*>(sender());
    if (!socket) return;
    connections_.remove(socket);
    socket->deleteLater();
}

void McpServer::onReadyRead()
{
    auto* socket = qobject_cast<QTcpSocket*>(sender());
    if (!socket) return;
    auto it = connections_.find(socket);
    if (it == connections_.end()) return;
    it->buffer += socket->readAll();
    if (it->buffer.size() > (16 << 20)) {
        respond(socket, 413, QByteArray("{\"error\":\"request too large\"}"));
        return;
    }
    if (!it->headersComplete) {
        int end = it->buffer.indexOf("\r\n\r\n");
        if (end < 0) return;
        QByteArray header = it->buffer.left(end);
        it->buffer.remove(0, end + 4);
        int firstEol = header.indexOf("\r\n");
        QByteArray requestLine = firstEol >= 0 ? header.left(firstEol) : header;
        QList<QByteArray> parts = requestLine.split(' ');
        it->method = parts.value(0);
        it->path = parts.value(1);
        int contentLength = 0;
        for (const QByteArray& line : header.split('\n')) {
            QByteArray trimmed = line.trimmed();
            if (trimmed.toLower().startsWith("content-length:"))
                contentLength = trimmed.mid(15).trimmed().toInt();
        }
        it->contentLength = std::max(0, contentLength);
        it->headersComplete = true;
        if (it->buffer.size() < it->contentLength) return;
        it->buffer.truncate(it->contentLength);
    } else if (it->buffer.size() < it->contentLength) {
        return;
    }
    processRequest(socket);
}

void McpServer::processRequest(QTcpSocket* socket)
{
    auto it = connections_.find(socket);
    if (it == connections_.end()) return;
    QByteArray body = it->buffer;
    it->buffer.clear();
    it->headersComplete = false;
    it->contentLength = 0;

    if (it->method == "OPTIONS") {
        respond(socket, 204, QByteArray(), "application/json", true);
        return;
    }
    if (it->method == "GET") {
        QJsonObject info{{"name", "x64sandbox"},
                         {"protocol", "MCP"},
                         {"transport", "streamable-http"},
                         {"endpoint", "/mcp"}};
        respond(socket, 200, QJsonDocument(info).toJson(QJsonDocument::Compact));
        return;
    }
    if (it->method != "POST") {
        QJsonObject err{{"jsonrpc", "2.0"},
                        {"id", QJsonValue()},
                        {"error", QJsonObject{{"code", -32600},
                                              {"message", "use POST /mcp"}}}};
        respond(socket, 405, QJsonDocument(err).toJson(QJsonDocument::Compact));
        return;
    }
    if (body.isEmpty()) {
        QJsonObject err{{"jsonrpc", "2.0"},
                        {"id", QJsonValue()},
                        {"error", QJsonObject{{"code", -32700},
                                              {"message", "empty body"}}}};
        respond(socket, 400, QJsonDocument(err).toJson(QJsonDocument::Compact));
        return;
    }

    QJsonParseError parseError{};
    QJsonDocument doc = QJsonDocument::fromJson(body, &parseError);
    if (parseError.error != QJsonParseError::NoError) {
        QJsonObject err{{"jsonrpc", "2.0"},
                        {"id", QJsonValue()},
                        {"error", QJsonObject{{"code", -32700},
                                              {"message", "parse error"}}}};
        respond(socket, 400, QJsonDocument(err).toJson(QJsonDocument::Compact));
        return;
    }

    auto call = [this](const QString& name, const QJsonObject& args) {
        static const QSet<QString> guiTools = {
            "static_functions", "static_disassembly", "xrefs", "imports",
            "decompile_function",
        };
        if (guiTools.contains(name) && guiBridge_) {
            QJsonObject result;
            const bool invoked = QMetaObject::invokeMethod(
                guiBridge_, "mcpGuiTool", Qt::BlockingQueuedConnection,
                Q_RETURN_ARG(QJsonObject, result),
                Q_ARG(QString, name), Q_ARG(QJsonObject, args));
            if (!invoked) return mcpError("GUI bridge did not accept the call");
            return result;
        }
        QJsonObject result;
        if (!worker_) return mcpError("emulator worker unavailable");
        bool invoked = QMetaObject::invokeMethod(
            worker_, "mcpCall", Qt::BlockingQueuedConnection,
            Q_RETURN_ARG(QJsonObject, result),
            Q_ARG(QString, name), Q_ARG(QJsonObject, args));
        if (!invoked) return mcpError("emulator worker did not accept the call");
        return result;
    };

    if (doc.isArray()) {
        QJsonArray responses;
        for (const QJsonValue& v : doc.array()) {
            if (!v.isObject()) continue;
            QJsonObject reply;
            if (mcpHandleRpc(v.toObject(), call, reply)) responses.append(reply);
        }
        if (responses.isEmpty()) {
            respond(socket, 202, QByteArray(), "application/json", true);
        } else {
            respond(socket, 200, QJsonDocument(responses).toJson(QJsonDocument::Compact));
        }
        return;
    }

    QJsonObject reply;
    if (!mcpHandleRpc(doc.object(), call, reply)) {
        respond(socket, 202, QByteArray(), "application/json", true);
        return;
    }
    respond(socket, 200, QJsonDocument(reply).toJson(QJsonDocument::Compact));
}

void McpServer::respond(QTcpSocket* socket, int status, const QByteArray& body,
                        const char* contentType, bool notification)
{
    QByteArray statusText;
    switch (status) {
    case 200: statusText = "OK"; break;
    case 202: statusText = "Accepted"; break;
    case 204: statusText = "No Content"; break;
    case 400: statusText = "Bad Request"; break;
    case 404: statusText = "Not Found"; break;
    case 405: statusText = "Method Not Allowed"; break;
    case 413: statusText = "Payload Too Large"; break;
    default: statusText = "OK"; break;
    }
    QByteArray response;
    response += "HTTP/1.1 " + QByteArray::number(status) + " " + statusText + "\r\n";
    response += "Content-Type: " + QByteArray(contentType) + "\r\n";
    response += "Content-Length: " + QByteArray::number(body.size()) + "\r\n";
    response += "Access-Control-Allow-Origin: *\r\n";
    response += "Access-Control-Allow-Headers: content-type, mcp-session-id\r\n";
    response += "Access-Control-Allow-Methods: POST, GET, OPTIONS\r\n";
    response += "Connection: close\r\n\r\n";
    if (!notification) response += body;
    socket->write(response);
    socket->flush();
    socket->disconnectFromHost();
}
