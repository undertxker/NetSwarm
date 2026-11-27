import AppKit
import Foundation
import Network
import WebKit

struct Device: Codable {
    let id: UUID
    let name: String
    let host: String
    let user: String
    let port: Int
    let web: String?

    var ipv6: Bool {
        let parts = host.split(separator: "%", omittingEmptySubsequences: false)
        guard let address = parts.first, IPv6Address(String(address)) != nil, parts.count <= 2 else { return false }
        return parts.count == 1 || parts[1].range(of: #"^[A-Za-z0-9_]{1,15}$"#, options: .regularExpression) != nil
    }

    var isValid: Bool {
        let hostPattern = #"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$"#
        let userPattern = #"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$"#
        return (1...80).contains(name.count) &&
            host.count <= 253 &&
            (ipv6 || host.range(of: hostPattern, options: .regularExpression) != nil) &&
            (user.isEmpty || user.range(of: userPattern, options: .regularExpression) != nil) &&
            ["", "http", "https"].contains(web ?? "") &&
            (1...65535).contains(port)
    }
}

struct Lab {
    let executable: URL
    let home: URL

    static func installed() -> Lab? {
        let resources = Bundle.main
        let parent = resources.bundleURL.deletingLastPathComponent()
        var workspaces = [parent, parent.deletingLastPathComponent()]
        if let path = resources.object(forInfoDictionaryKey: "NetSwarmWorkspace") as? String {
            workspaces.append(URL(fileURLWithPath: path, isDirectory: true))
        }
        let workspaceLabs = workspaces.map {
            Lab(executable: $0.appendingPathComponent("work/lima-bin/bin/limactl"),
                home: $0.appendingPathComponent("work/lm"))
        }
        let defaultLabs = ["/opt/homebrew/bin/limactl", "/usr/local/bin/limactl"].map {
            Lab(executable: URL(fileURLWithPath: $0),
                home: FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".lima"))
        }
        return (workspaceLabs + defaultLabs).first {
            FileManager.default.isExecutableFile(atPath: $0.executable.path) &&
                FileManager.default.fileExists(atPath: $0.home.appendingPathComponent("netswarm/lima.yaml").path)
        }
    }
}

struct CommandOutput {
    let status: Int32
    let stdout: Data
    let stderr: String
}

struct OperationError: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

final class Discovery: NSObject, NetServiceBrowserDelegate, NetServiceDelegate {
    private var browsers: [NetServiceBrowser] = []
    private var found: [String: NetService] = [:]

    override init() {
        super.init()
        for type in ["_ssh._tcp.", "_http._tcp.", "_https._tcp.", "_workstation._tcp.", "_smb._tcp."] {
            let browser = NetServiceBrowser()
            browser.delegate = self
            browser.searchForServices(ofType: type, inDomain: "local.")
            browsers.append(browser)
        }
    }

    deinit {
        for browser in browsers { browser.stop() }
        for service in found.values { service.stop() }
    }

    var services: [[String: String]] {
        found.values.compactMap { service in
            guard let host = service.hostName else { return nil }
            return ["host": host, "name": service.name, "type": service.type,
                    "port": String(service.port), "source": "Bonjour"]
        }
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didFind service: NetService, moreComing: Bool) {
        let key = service.name + "|" + service.type + "|" + service.domain
        found[key] = service
        service.delegate = self
        service.resolve(withTimeout: 4)
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didRemove service: NetService, moreComing: Bool) {
        let key = service.name + "|" + service.type + "|" + service.domain
        found.removeValue(forKey: key)?.stop()
    }
}

func runCommand(_ executable: URL, _ arguments: [String], environment: [String: String]? = nil,
                input: FileHandle? = nil, timeout: TimeInterval) throws -> CommandOutput {
    let fm = FileManager.default
    let folder = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try fm.createDirectory(at: folder, withIntermediateDirectories: false,
                           attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: folder) }
    let stdout = folder.appendingPathComponent("stdout")
    let stderr = folder.appendingPathComponent("stderr")
    try Data().write(to: stdout)
    try Data().write(to: stderr)
    let output = try FileHandle(forWritingTo: stdout)
    let errors = try FileHandle(forWritingTo: stderr)
    defer {
        try? output.close()
        try? errors.close()
    }

    let process = Process()
    process.executableURL = executable
    process.arguments = arguments
    process.environment = environment
    process.standardInput = input ?? FileHandle.nullDevice
    process.standardOutput = output
    process.standardError = errors
    let finished = DispatchSemaphore(value: 0)
    process.terminationHandler = { _ in finished.signal() }
    try process.run()
    if finished.wait(timeout: .now() + timeout) == .timedOut {
        if process.isRunning { process.terminate() }
        if finished.wait(timeout: .now() + 2) == .timedOut, process.isRunning {
            kill(process.processIdentifier, SIGKILL)
        }
        throw OperationError("Команда не ответила вовремя.")
    }
    return try CommandOutput(status: process.terminationStatus,
                             stdout: Data(contentsOf: stdout),
                             stderr: String(contentsOf: stderr, encoding: .utf8))
}

func shellQuote(_ value: String) -> String {
    "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
}

final class Desktop: NSObject, NSApplicationDelegate, WKScriptMessageHandler, WKNavigationDelegate {
    private let labQueue = DispatchQueue(label: "ru.netswarm.lab", qos: .userInitiated)
    private let probeQueue = DispatchQueue(label: "ru.netswarm.probes", qos: .userInitiated, attributes: .concurrent)
    private let deviceKey = "netSwarmDevices"
    private let simulationKey = "netSwarmSimulation"
    private var discovery: Discovery?
    private let links = ["client-r1", "r1-r2", "r2-r4", "r1-r3", "r3-r4", "r4-server"]
    private let nodes = ["client", "r1", "r2", "r3", "r4", "server"]
    private var devices: [Device] = []
    private var window: NSWindow!
    private var web: WKWebView!
    private var dashboard: URL!

    func applicationDidFinishLaunching(_ notification: Notification) {
        if let saved = UserDefaults.standard.data(forKey: deviceKey),
           let decoded = try? JSONDecoder().decode([Device].self, from: saved) {
            devices = decoded.filter(\.isValid)
        }
        guard let html = Bundle.main.url(forResource: "index", withExtension: "html") else {
            NSAlert(error: OperationError("Файл интерфейса отсутствует в NetSwarm.app.")).runModal()
            NSApp.terminate(nil)
            return
        }
        dashboard = html
        addMenu()

        let config = WKWebViewConfiguration()
        config.userContentController.add(self, name: "netSwarm")
        web = WKWebView(frame: .zero, configuration: config)
        web.navigationDelegate = self
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1130, height: 800),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: false)
        window.title = "NetSwarm"
        window.backgroundColor = NSColor(srgbRed: 0.067, green: 0.09, blue: 0.098, alpha: 1)
        window.minSize = NSSize(width: 565, height: 510)
        window.contentView = web
        window.center()
        window.makeKeyAndOrderFront(nil)
        web.loadFileURL(html, allowingReadAccessTo: html)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        decisionHandler(action.request.url == dashboard && action.targetFrame?.isMainFrame == true ? .allow : .cancel)
    }

    private func addMenu() {
        let bar = NSMenu()
        let app = NSMenu(title: "NetSwarm")
        app.addItem(withTitle: "Закрыть NetSwarm", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        let appItem = NSMenuItem()
        appItem.submenu = app
        bar.addItem(appItem)

        let edit = NSMenu(title: "Правка")
        edit.addItem(withTitle: "Вырезать", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Копировать", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Вставить", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Выделить всё", action: #selector(NSResponder.selectAll(_:)), keyEquivalent: "a")
        let editItem = NSMenuItem()
        editItem.submenu = edit
        bar.addItem(editItem)
        NSApp.mainMenu = bar
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "netSwarm", message.frameInfo.isMainFrame,
              message.frameInfo.request.url == dashboard,
              let body = message.body as? [String: Any],
              let id = body["id"] as? String, let action = body["action"] as? String else { return }
        let data = body["data"] as? [String: Any] ?? [:]
        do {
            try handle(action, data: data, id: id)
        } catch {
            reply(id, ["error": error.localizedDescription])
        }
    }

    private func handle(_ action: String, data: [String: Any], id: String) throws {
        switch action {
        case "snapshot", "start", "restore":
            runLab([action], id: id)
        case "link", "isolate":
            let isLink = action == "link"
            guard let target = data[isLink ? "link" : "node"] as? String, (isLink ? links : nodes).contains(target),
                  let state = data["state"] as? String, ["up", "down"].contains(state) else {
                throw OperationError("Выбери канал или узел стенда.")
            }
            runLab([action, target, state], id: id)
        case "node":
            guard let node = data["node"] as? String, nodes.contains(node), let lab = Lab.installed() else {
                throw OperationError("Узел или Linux-стенд недоступен.")
            }
            try openTerminal(lab.executable, arguments: [
                "shell", "--start", "--tty=true", "--workdir", "/tmp", "netswarm",
                "sudo", "docker", "exec", "-it", "clab-netswarm-" + node, "sh"
            ], limaHome: lab.home, id: id)
        case "listDevices":
            reply(id, ["devices": try encodedDevices(devices)])
        case "loadSimulation":
            reply(id, ["model": UserDefaults.standard.string(forKey: simulationKey) ?? ""])
        case "saveSimulation":
            guard let model = data["model"] as? String, model.utf8.count < 200_000 else {
                throw OperationError("Не удалось сохранить модель.")
            }
            UserDefaults.standard.set(model, forKey: simulationKey)
            reply(id, ["ok": true])
        case "startDiscovery":
            if discovery == nil { discovery = Discovery() }
            reply(id, ["ok": true])
        case "stopDiscovery":
            discovery = nil
            reply(id, ["ok": true])
        case "discover":
            readNeighbors(discovery?.services ?? [], id: id)
        case "addDevice":
            let device = Device(id: UUID(), name: field("name", in: data), host: field("host", in: data),
                                user: field("user", in: data), port: Int(field("port", in: data)) ?? 0,
                                web: field("web", in: data))
            guard device.isValid else {
                throw OperationError("Проверь имя, IP или DNS-адрес, SSH-логин и порт от 1 до 65535.")
            }
            try saveDevices(devices + [device], id: id)
        case "removeDevice", "ping", "ssh", "web":
            guard let value = data["device"] as? String, let key = UUID(uuidString: value),
                  let device = devices.first(where: { $0.id == key }) else {
                throw OperationError("Устройство не найдено.")
            }
            switch action {
            case "removeDevice":
                try saveDevices(devices.filter { $0.id != key }, id: id)
            case "ssh":
                guard !device.user.isEmpty else { throw OperationError("SSH-логин не указан.") }
                try openTerminal(URL(fileURLWithPath: "/usr/bin/ssh"), arguments: [
                    "-o", "StrictHostKeyChecking=ask", "-o", "ConnectTimeout=8",
                    "-p", String(device.port), device.user + "@" + device.host
                ], id: id)
            case "web":
                guard let scheme = device.web, !scheme.isEmpty else {
                    throw OperationError("Веб-интерфейс не указан.")
                }
                var address = URLComponents()
                address.scheme = scheme
                address.host = device.ipv6 ? "[" + device.host + "]" : device.host
                guard let url = address.url, NSWorkspace.shared.open(url) else {
                    throw OperationError("Не удалось открыть адрес в браузере.")
                }
                reply(id, ["ok": true])
            default:
                checkPing(device, id: id)
            }
        default:
            throw OperationError("Действие не поддерживается.")
        }
    }

    private func runLab(_ arguments: [String], id: String) {
        labQueue.async { [self] in
            do {
                guard let lab = Lab.installed(),
                      let bridge = Bundle.main.url(forResource: "lab_bridge", withExtension: "py") else {
                    throw OperationError("Виртуальная машина NetSwarm не найдена на этом Mac.")
                }
                let input = try FileHandle(forReadingFrom: bridge)
                defer { try? input.close() }
                var environment = ProcessInfo.processInfo.environment
                environment["LIMA_HOME"] = lab.home.path
                let start = arguments.first == "start"
                var command = ["shell", "--tty=false", "--workdir", "/tmp"]
                if start { command.append("--start") }
                command += ["netswarm", "sudo", "-n", "python3", "-"] + arguments
                let result = try runCommand(lab.executable, command, environment: environment,
                                            input: input, timeout: start ? 150 : 55)
                guard result.status == 0 else {
                    let message = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                    throw OperationError(message.isEmpty ? "Linux-стенд не ответил." : String(message.suffix(650)))
                }
                let json = try JSONSerialization.jsonObject(with: result.stdout) as? [String: Any]
                reply(id, json ?? ["error": "Стенд прислал нечитаемый ответ."])
            } catch {
                reply(id, ["error": error.localizedDescription])
            }
        }
    }

    private func checkPing(_ device: Device, id: String) {
        probeQueue.async { [self] in
            do {
                let command = URL(fileURLWithPath: device.ipv6 ? "/sbin/ping6" : "/sbin/ping")
                let args = ["-n", "-c", "1"] + (device.ipv6 ? [] : ["-W", "1500"]) + [device.host]
                let result = try runCommand(command, args, timeout: 5)
                let output = String(decoding: result.stdout, as: UTF8.self)
                let line = output.split(separator: "\n").first { $0.contains("time=") }
                let detail = result.status == 0 ? (line.map(String.init) ?? "Получен ответ") : "Нет ответа на ping"
                reply(id, ["ok": result.status == 0, "detail": detail])
            } catch {
                reply(id, ["ok": false, "detail": error.localizedDescription])
            }
        }
    }

    private func readNeighbors(_ services: [[String: String]], id: String) {
        probeQueue.async { [self] in
            var neighbors = services
            let arp = try? runCommand(URL(fileURLWithPath: "/usr/sbin/arp"), ["-an"], timeout: 3)
            let ndp = try? runCommand(URL(fileURLWithPath: "/usr/sbin/ndp"), ["-an"], timeout: 3)
            let arpOutput = String(decoding: arp?.stdout ?? Data(), as: UTF8.self)
            for line in arpOutput.split(separator: "\n") {
                let fields = line.split(whereSeparator: \.isWhitespace)
                guard fields.count >= 6, fields[1].hasPrefix("("), fields[1].hasSuffix(")"), fields[4] == "on" else { continue }
                let (host, mac, interface) = (String(fields[1].dropFirst().dropLast()), String(fields[3]), String(fields[5]))
                guard let address = IPv4Address(host), !address.isMulticast,
                      !mac.hasPrefix("("), mac != "ff:ff:ff:ff:ff:ff" else { continue }
                neighbors.append(["host": host, "interface": interface, "mac": mac, "source": "ARP"])
            }
            let ndpOutput = String(decoding: ndp?.stdout ?? Data(), as: UTF8.self)
            for line in ndpOutput.split(separator: "\n").dropFirst() {
                let fields = line.split(whereSeparator: \.isWhitespace)
                guard fields.count >= 4, !fields[1].hasPrefix("("), fields[1].contains(":"),
                      fields[3] != "permanent", fields[3] != "expired" else { continue }
                let endpoint = fields[0].split(separator: "%", maxSplits: 1)[0]
                guard let address = IPv6Address(String(endpoint)), !address.isMulticast else { continue }
                neighbors.append(["host": String(fields[0]), "interface": String(fields[2]),
                                  "mac": String(fields[1]), "source": "NDP"])
            }
            reply(id, ["neighbors": neighbors])
        }
    }

    private func field(_ key: String, in data: [String: Any]) -> String {
        (data[key] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func encodedDevices(_ entries: [Device]) throws -> Any {
        try JSONSerialization.jsonObject(with: JSONEncoder().encode(entries))
    }

    private func saveDevices(_ entries: [Device], id: String) throws {
        let encoded = try JSONEncoder().encode(entries)
        let json = try JSONSerialization.jsonObject(with: encoded)
        UserDefaults.standard.set(encoded, forKey: deviceKey)
        devices = entries
        reply(id, ["devices": json])
    }

    private func openTerminal(_ executable: URL, arguments: [String], limaHome: URL? = nil, id: String) throws {
        let fm = FileManager.default
        let file = fm.temporaryDirectory.appendingPathComponent("NetSwarm-" + UUID().uuidString + ".command")
        let environment = limaHome.map { "export LIMA_HOME=" + shellQuote($0.path) + "\n" } ?? ""
        let command = ([executable.path] + arguments).map(shellQuote).joined(separator: " ")
        let script = "#!/bin/bash\n/bin/rm -f -- \"$0\"\n" + environment + "exec " + command + "\n"
        try Data(script.utf8).write(to: file, options: [.withoutOverwriting])
        do {
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: file.path)
            guard let terminal = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.Terminal") else {
                throw OperationError("Приложение «Терминал» недоступно.")
            }
            NSWorkspace.shared.open([file], withApplicationAt: terminal, configuration: .init()) { [weak self] _, error in
                if let error {
                    try? fm.removeItem(at: file)
                    self?.reply(id, ["error": error.localizedDescription])
                } else {
                    self?.reply(id, ["ok": true])
                }
            }
        } catch {
            try? fm.removeItem(at: file)
            throw error
        }
    }

    private func reply(_ id: String, _ result: [String: Any]) {
        DispatchQueue.main.async { [weak self] in
            self?.web.callAsyncJavaScript("window.receiveNative(requestID, result)", arguments: [
                "requestID": id, "result": result
            ], in: nil, in: .page, completionHandler: nil)
        }
    }
}

let app = NSApplication.shared
let desktop = Desktop()
app.setActivationPolicy(.regular)
app.delegate = desktop
app.run()
