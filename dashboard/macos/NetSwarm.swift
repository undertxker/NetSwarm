import AppKit
import Foundation
import Network
import SystemConfiguration
import UniformTypeIdentifiers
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

private func projectFolders() -> [URL] {
    let resources = Bundle.main
    let parent = resources.bundleURL.deletingLastPathComponent()
    var folders = [parent, parent.deletingLastPathComponent()]
    if let path = resources.object(forInfoDictionaryKey: "NetSwarmWorkspace") as? String, !path.isEmpty {
        folders.append(URL(fileURLWithPath: path, isDirectory: true))
    }
    return folders
}

struct Lab {
    let executable: URL
    let home: URL
    static func installed() -> Lab? {
        let workspaceLabs = projectFolders().map {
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

struct AgentRuntime {
    let executable: URL
    let weights: URL

    static func installed() -> AgentRuntime? {
        guard let runtime = Bundle.main.resourceURL?.appendingPathComponent("agent-runtime") else { return nil }
        let executable = runtime.appendingPathComponent("llama-server")
        let weights = runtime.appendingPathComponent("qwen2.5-3b-instruct-q4_k_m.gguf")
        guard FileManager.default.isExecutableFile(atPath: executable.path),
              FileManager.default.isReadableFile(atPath: weights.path) else { return nil }
        return AgentRuntime(executable: executable, weights: weights)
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

struct SegmentReview {
    let control: String
    let tested: String
    let allowAccess: Bool

    private struct Reading {
        let name: String
        let target: String
        let time: Double?
        let success: Bool?
        let hasHTTPResponse: Bool
        let detail: String

        init(_ record: [String: Any], online: Bool, now: Double) {
            let state = record["snapshot"] as? [String: Any] ?? [:]
            let probe = state["probe"] as? [String: Any] ?? [:]
            name = state["device"] as? String ?? record["source"] as? String ?? "Агент"
            target = state["target"] as? String ?? ""
            let recorded = probe["time"] as? Double
            time = recorded.flatMap { $0.isFinite && $0 > 0 && $0 <= now + 5 ? $0 : nil }
            let error = probe["error"] as? String ?? ""
            if online && (record["connected"] as? Bool != true || state["lifecycle"] as? String != "running") {
                success = nil
                detail = "Нет свежего сигнала от агента."
            } else if probe["measured"] as? Bool != true || time == nil {
                success = nil
                detail = "Нет выполненной HTTP-пробы с действительным временем."
            } else if online && now - (time ?? 0) > 30 {
                success = nil
                detail = "Последняя HTTP-проба старше 30 секунд."
            } else {
                success = probe["ok"] as? Bool
                detail = success == true ? "Контрольный HTTP-ответ получен." : "Успешный HTTP-ответ не получен."
            }
            hasHTTPResponse = success == true || (success == false &&
                (error.range(of: #"^HTTP [1-5][0-9]{2}$"#, options: .regularExpression) != nil ||
                 error == "unexpected response body"))
        }

        var evidence: String {
            guard let time else { return name }
            return name + " · " + ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: time))
        }

        var actual: String {
            if hasHTTPResponse && success == false { return "Получен HTTP-ответ с другим кодом или содержимым." }
            return detail
        }
    }

    func report(_ evidence: [String: Any], now: Date = Date()) throws -> [String: Any] {
        if let error = evidence["error"] as? String { throw OperationError(error) }
        let records = evidence["records"] as? [[String: Any]] ?? []
        func record(_ key: String) -> [String: Any]? {
            records.first { (($0["sourceID"] ?? $0["source"]) as? String) == key && $0["snapshot"] is [String: Any] }
        }
        guard control != tested, let baseline = record(control), let candidate = record(tested) else {
            throw OperationError("Обнови показания и выбери двух разных агентов.")
        }
        let online = evidence["network"] as? Bool == true
        let reference = Reading(baseline, online: online, now: now.timeIntervalSince1970)
        let sample = Reading(candidate, online: online, now: now.timeIntervalSince1970)
        if !online, let one = baseline["snapshot"] as? [String: Any],
           let two = candidate["snapshot"] as? [String: Any], NSDictionary(dictionary: one).isEqual(to: two) {
            throw OperationError("Выбраны копии одного снимка. Нужна проба с каждого сегмента.")
        }
        let parts = reference.target.split(separator: ":")
        guard reference.target == sample.target, parts.count == 2, let address = IPv4Address(String(parts[0])),
              let first = address.rawValue.first, first > 0, first != 127, first < 224,
              let port = UInt16(parts[1]), port > 0 else {
            throw OperationError("Оба агента должны проверять один IPv4-адрес и порт тестового сервиса в сети.")
        }
        let closeInTime = reference.time.flatMap { controlTime in
            sample.time.map { abs(controlTime - $0) <= 30 }
        } ?? false
        let referenceStatus = reference.success == true ? "pass" : reference.success == false ? "attention" : "unknown"
        var status = "unknown"
        var finding: String?
        if allowAccess && sample.success == true {
            status = "pass"
        } else if !allowAccess && sample.hasHTTPResponse {
            status = "attention"
            finding = "Из проверяемого сегмента получен HTTP-ответ при ожидаемом закрытом доступе"
        } else if sample.success == false && reference.success == true && closeInTime {
            status = allowAccess ? "attention" : "observed"
            if allowAccess { finding = "Из проверяемого сегмента сервис не прошёл контрольную HTTP-пробу" }
        }
        let pairing = !closeInTime ? "Между пробами больше 30 секунд или время неизвестно."
            : reference.success == true ? "Контрольный сервис ответил в том же интервале." : "Доступность контрольного сервиса не подтверждена."
        let findings: [[String: String]] = finding.map { title in
            [["node": sample.name, "rule": "segment_http", "title": title,
              "evidence": sample.actual + " " + sample.evidence,
              "advice": "Сверь направление с правилами и журналом маршрутизатора.", "level": allowAccess ? "warning" : "high"]]
        } ?? []
        return ["source": "segments", "name": "Доступ между сегментами", "flowTarget": reference.target,
                "liveEvidence": online, "findings": findings, "criteriaVersion": 1,
                "checkedAt": ISO8601DateFormatter().string(from: now),
                "checks": [
                    ["title": "Контрольный клиент", "expected": "Ожидается успешный ответ тестовой службы.",
                     "actual": reference.actual, "evidence": reference.evidence, "status": referenceStatus],
                    ["title": "Клиент из проверяемого сегмента",
                     "expected": allowAccess ? "Доступ разрешён." : "Доступ закрыт.",
                     "actual": sample.actual, "evidence": sample.evidence + " · " + pairing, "status": status]
                ]]
    }
}

struct ProtectionProfile: Codable {
    struct Zones: Codable {
        var external = ["wan"]
        var protected = ["lan"]
        var isolated: [String] = []
    }

    static let storageKey = "netSwarmProtectionProfile"
    var enforceTCP = false
    var allowedTCP: [Int] = []
    var requireStealth = false
    var restrictDownloadedApps = false
    var zones = Zones()

    func validated() throws -> ProtectionProfile {
        guard allowedTCP.count <= 128, allowedTCP.allSatisfy({ (1...65535).contains($0) }) else {
            throw OperationError("Укажи до 128 TCP-портов в диапазоне от 1 до 65535.")
        }
        let groups = [zones.external, zones.protected, zones.isolated]
        let names = groups.flatMap { $0 }
        guard !zones.external.isEmpty, !zones.protected.isEmpty, groups.allSatisfy({ $0.count <= 8 }),
              names.allSatisfy({ $0.range(of: #"^[A-Za-z0-9_][A-Za-z0-9_-]{0,31}$"#, options: .regularExpression) != nil }),
              Set(names).count == names.count else {
            throw OperationError("Задай до восьми уникальных имён на группу. Внешние и защищаемые зоны обязательны.")
        }
        var normalized = self
        normalized.allowedTCP = Set(allowedTCP).sorted()
        return normalized
    }

    static func load() -> ProtectionProfile {
        guard let data = UserDefaults.standard.data(forKey: storageKey),
              let decoded = try? JSONDecoder().decode(Self.self, from: data), let profile = try? decoded.validated() else { return Self() }
        return profile
    }
}

struct LANProbeTarget {
    let host: String
    let interface: String
}

final class LANSearch {
    private let lock = NSLock()
    private var next = 0
    private var cancelled = false
    private var results: [[String: Any]] = []

    func cancel() {
        lock.lock()
        cancelled = true
        lock.unlock()
    }

    private func target(in targets: [LANProbeTarget]) -> LANProbeTarget? {
        lock.lock()
        defer { lock.unlock() }
        guard !cancelled, next < targets.count else { return nil }
        defer { next += 1 }
        return targets[next]
    }

    func run(_ targets: [LANProbeTarget], known: Set<String>) -> [[String: Any]] {
        DispatchQueue.concurrentPerform(iterations: min(8, targets.count)) { _ in
            while let target = target(in: targets) {
                guard let result = try? runCommand(URL(fileURLWithPath: "/sbin/ping"),
                    ["-n", "-b", target.interface, "-c", "1", "-t", "1", target.host], timeout: 2.5),
                    result.status == 0 || (result.status == 2 && known.contains(target.host)) else { continue }
                let outcome = result.status == 0 ? "reply" : "noReply"
                let record: [String: Any] = ["host": target.host, "interface": target.interface, "outcome": outcome,
                    "detail": result.status == 0 ? "Получен ответ" : "Нет ответа на ping",
                    "at": Date().timeIntervalSince1970 * 1000]
                lock.lock()
                results.append(record)
                lock.unlock()
            }
        }
        return results
    }
}

struct LLDPSource {
    let host: String
    let version: String
    let user: String
    let auth: String
    let privacy: String
    let community: String

    var isValid: Bool {
        guard IPv4Address(host) != nil else { return false }
        if version == "2c" { return Self.validSecret(community, minimum: 1) }
        return version == "3" && user.range(of: #"^[A-Za-z0-9_.@-]{1,32}$"#, options: .regularExpression) != nil &&
            Self.validSecret(auth, minimum: 8) && Self.validSecret(privacy, minimum: 8)
    }

    private static func validSecret(_ text: String, minimum: Int) -> Bool {
        (minimum...128).contains(text.utf8.count) &&
            text.utf8.allSatisfy { (33...126).contains($0) && ![34, 35, 39, 92].contains($0) }
    }

    var configuration: String {
        if version == "2c" { return "defCommunity " + community + "\n" }
        return ["defSecurityName " + user, "defSecurityLevel authPriv", "defAuthType SHA", "defPrivType AES",
                "defAuthPassphrase " + auth, "defPrivPassphrase " + privacy].joined(separator: "\n") + "\n"
    }
}

struct LLDPReport {
    let host: String
    let nodes: [[String: String]]
    let links: [[String: Any]]
    let forwarding: [[String: String]]
    let checkedAt: String?
    let error: String?
}

enum LLDP {
    static let root = ".1.0.8802.1.1.2.1"
    private static let forwardingRoot = ".1.3.6.1.2.1.17.4.3.1"

    static func read(_ source: LLDPSource) -> LLDPReport {
        do {
            let fm = FileManager.default
            let folder = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
            try fm.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            defer { try? fm.removeItem(at: folder) }
            let configuration = folder.appendingPathComponent("snmp.conf")
            try Data(source.configuration.utf8).write(to: configuration)
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: configuration.path)
            var environment = ProcessInfo.processInfo.environment
            environment["SNMPCONFPATH"] = folder.path
            environment["SNMP_PERSISTENT_DIR"] = folder.path
            environment["MIBS"] = ""
            func walk(_ oid: String, timeout: TimeInterval) throws -> String {
                let output = try runCommand(URL(fileURLWithPath: "/usr/bin/snmpbulkwalk"),
                                            ["-v", source.version, "-Onx", "-t", "1", "-r", "0",
                                             "udp:" + source.host + ":161", oid], environment: environment, timeout: timeout)
                guard output.status == 0 else { throw OperationError("SNMP не ответил или отклонил запрос.") }
                return String(decoding: output.stdout, as: UTF8.self)
            }
            let output = try walk(root, timeout: 4)
            let forwarding = (try? walk(forwardingRoot, timeout: 3)) ?? ""
            return try parse(output, host: source.host, forwarding: forwarding)
        } catch {
            return LLDPReport(host: source.host, nodes: [], links: [], forwarding: [],
                              checkedAt: nil, error: error.localizedDescription)
        }
    }

    private static func values(_ output: String, root: String) -> [String: String] {
        var entries: [String: String] = [:]
        var key: String?
        for line in output.split(separator: "\n") {
            if let separator = line.range(of: " = "), line.hasPrefix(root + ".") {
                let oid = String(line[..<separator.lowerBound].dropFirst(root.count + 1))
                key = oid
                entries[oid] = String(line[separator.upperBound...])
            } else if let key, entries[key]?.hasPrefix("Hex-STRING:") == true,
                      line.first?.isWhitespace == true {
                entries[key]?.append(" " + line.trimmingCharacters(in: .whitespaces))
            }
        }
        return entries
    }

    private static func bytes(_ value: String?) -> [UInt8]? {
        guard let value, value.hasPrefix("Hex-STRING:") else { return nil }
        let parts = value.dropFirst("Hex-STRING:".count).split(whereSeparator: \.isWhitespace)
        let bytes = parts.compactMap { UInt8($0, radix: 16) }
        return bytes.count == parts.count && !bytes.isEmpty ? bytes : nil
    }

    private static func text(_ value: String?) -> String? {
        let decoded: String
        if let bytes = bytes(value) {
            decoded = String(decoding: bytes, as: UTF8.self)
        } else if let value, value.hasPrefix("STRING:") {
            decoded = value.dropFirst("STRING:".count).trimmingCharacters(in: CharacterSet(charactersIn: " \""))
        } else {
            return nil
        }
        let clean = String(decoded.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) })
            .trimmingCharacters(in: .whitespaces)
        return clean.isEmpty ? nil : String(clean.prefix(120))
    }

    private static func node(_ raw: String?, subtype: String?, name: String?) -> [String: String]? {
        guard let data = bytes(raw) ?? text(raw).map({ Array($0.utf8) }) else { return nil }
        let kind = subtype?.split(separator: " ").last.map(String.init) ?? ""
        let hex = data.map { String(format: "%02x", Int($0)) }.joined(separator: ":")
        var node = ["id": "lldp:" + kind + ":" + hex, "name": name ?? (kind == "4" ? hex : text(raw) ?? hex)]
        if kind == "4" && data.count == 6 { node["mac"] = hex }
        return node
    }

    private static func port(_ raw: String?, subtype: String?) -> String? {
        if subtype?.split(separator: " ").last == "3", let data = bytes(raw) {
            return data.map { String(format: "%02x", Int($0)) }.joined(separator: ":")
        }
        return text(raw)
    }

    private static func managementAddresses(_ entries: [String: String]) -> [String: String] {
        let prefix = "4.2.1.3."
        var addresses: [String: String] = [:]
        for key in entries.keys.sorted() where key.hasPrefix(prefix) {
            let index = key.dropFirst(prefix.count).split(separator: ".")
            guard index.count == 9, index[3] == "1", index[4] == "4" else { continue }
            let octets = index.suffix(4).compactMap { UInt8($0) }
            guard octets.count == 4, (1...223).contains(octets[0]), octets[0] != 127 else { continue }
            let row = index.prefix(3).joined(separator: ".")
            if addresses[row] == nil { addresses[row] = octets.map(String.init).joined(separator: ".") }
        }
        return addresses
    }

    private static func enabledCapabilities(_ value: String?) -> String? {
        guard let mask = bytes(value)?.first else { return nil }
        return [(0x08, "router"), (0x20, "bridge"), (0x10, "wlan")]
            .compactMap { bit, capability in Int(mask) & bit != 0 ? capability : nil }
            .joined(separator: ",")
    }

    private static func learnedMACs(_ output: String, device: String) -> [[String: String]] {
        let entries = values(output, root: forwardingRoot)
        return entries.keys.sorted().compactMap { key in
            guard key.hasPrefix("2.") else { return nil }
            let suffix = key.dropFirst(2)
            let octets = suffix.split(separator: ".").compactMap { UInt8($0) }
            guard octets.count == 6, octets[0] & 1 == 0,
                  entries["3." + suffix]?.split(separator: " ").last == "3",
                  let portValue = entries[key]?.split(separator: " ").last, let port = UInt16(portValue), port > 0 else { return nil }
            let mac = octets.map { String(format: "%02x", Int($0)) }.joined(separator: ":")
            return ["device": device, "mac": mac, "port": String(port)]
        }
    }

    static func parse(_ output: String, host: String, forwarding: String = "") throws -> LLDPReport {
        let entries = values(output, root: root)
        guard var local = node(entries["3.2.0"], subtype: entries["3.1.0"], name: text(entries["3.3.0"]) ?? host),
              let localID = local["id"] else {
            throw OperationError("Устройство не вернуло идентификатор LLDP-MIB.")
        }
        local["host"] = host
        local["capabilities"] = enabledCapabilities(entries["3.6.0"])
        var nodes: [[String: String]] = [local]
        var links: [[String: Any]] = []
        let management = managementAddresses(entries)
        let chassisPrefix = "4.1.1.5."
        for key in entries.keys.sorted() where key.hasPrefix(chassisPrefix) {
            let row = String(key.dropFirst(chassisPrefix.count))
            let index = row.split(separator: ".")
            guard index.count == 3,
                  var remote = node(entries[key], subtype: entries["4.1.1.4." + row], name: text(entries["4.1.1.9." + row])),
                  let remoteID = remote["id"], localID != remoteID,
                  let remotePort = port(entries["4.1.1.7." + row], subtype: entries["4.1.1.6." + row]) else { continue }
            let portNumber = String(index[1])
            let localPort = port(entries["3.7.1.3." + portNumber], subtype: entries["3.7.1.2." + portNumber])
                ?? "LLDP-порт " + portNumber
            remote["managementIP"] = management[row]
            remote["capabilities"] = enabledCapabilities(entries["4.1.1.12." + row])
            nodes.append(remote)
            links.append(["a": localID, "b": remoteID, "ports": [localPort, remotePort]])
        }
        return LLDPReport(host: host, nodes: nodes, links: links,
                          forwarding: learnedMACs(forwarding, device: localID),
                          checkedAt: ISO8601DateFormatter().string(from: Date()), error: nil)
    }

    static func topology(_ reports: [LLDPReport]) -> [String: Any] {
        var nodes: [String: [String: String]] = [:]
        var cables: [String: [String: Any]] = [:]
        var forwarding: [[String: String]] = []
        var sources: [[String: String]] = []
        for report in reports {
            sources.append(["host": report.host, "status": report.error ??
                "Связей LLDP: \(report.links.count) · MAC в таблице моста: \(report.forwarding.count)"])
            guard let checkedAt = report.checkedAt else { continue }
            forwarding.append(contentsOf: report.forwarding.map { row in
                var entry = row
                entry["source"] = report.host
                entry["checkedAt"] = checkedAt
                return entry
            })
            for var node in report.nodes {
                guard let id = node["id"] else { continue }
                if node["capabilities"] != nil {
                    node["capabilitiesSource"] = report.host
                    node["capabilitiesCheckedAt"] = checkedAt
                }
                let existing = nodes[id] ?? [:]
                nodes[id] = existing.merging(node) { current, new in
                    node["host"] != nil || existing["host"] == nil ? new : current
                }
            }
            for cable in report.links {
                guard let a = cable["a"] as? String, let b = cable["b"] as? String,
                      let ports = cable["ports"] as? [String], ports.count == 2 else { continue }
                let ordered = a < b ? [a, ports[0], b, ports[1]] : [b, ports[1], a, ports[0]]
                guard let encoded = try? JSONEncoder().encode(ordered) else { continue }
                let id = "lldp-cable:" + String(decoding: encoded, as: UTF8.self)
                let lastReading = cables[id]?["checkedAt"] as? String ?? ""
                if checkedAt >= lastReading {
                    cables[id] = ["id": id, "a": ordered[0], "b": ordered[2], "ports": [ordered[1], ordered[3]],
                                  "source": report.host, "checkedAt": checkedAt]
                }
            }
        }
        return ["nodes": nodes.keys.sorted().compactMap { nodes[$0] },
                "links": cables.keys.sorted().compactMap { cables[$0] },
                "forwarding": forwarding, "sources": sources]
    }
}

enum MACRegistry {
    static let assignments: [String: String] = {
        guard let file = Bundle.main.url(forResource: "mac-vendors", withExtension: "json"),
              let data = try? Data(contentsOf: file) else { return [:] }
        return (try? JSONDecoder().decode([String: String].self, from: data)) ?? [:]
    }()

    static func identify(_ address: String, using prefixes: [String: String]) -> [String: String]? {
        let octets = address.split(separator: ":", omittingEmptySubsequences: false)
        guard octets.count == 6, octets.allSatisfy({ (1...2).contains($0.count) }) else { return nil }
        let bytes = octets.compactMap { UInt8($0, radix: 16) }
        guard bytes.count == 6, bytes[0] & 1 == 0, bytes.contains(where: { $0 != 0 }) else { return nil }
        let hex = bytes.map { String(format: "%02X", Int($0)) }
        let mac = hex.joined(separator: ":").lowercased()
        if bytes[0] & 2 != 0 { return ["mac": mac, "macKind": "local"] }
        let digits = hex.joined()
        for (length, registry) in [(9, "MA-S"), (7, "MA-M"), (6, "MA-L")] {
            let prefix = String(digits.prefix(length))
            if let vendor = prefixes[prefix] {
                return ["mac": mac, "vendor": vendor, "macPrefix": prefix, "macRegistry": registry]
            }
        }
        return ["mac": mac, "macPrefix": String(digits.prefix(6))]
    }
}

final class Discovery: NSObject, NetServiceBrowserDelegate, NetServiceDelegate {
    private var browsers: [NetServiceBrowser] = []
    private var found: [String: NetService] = [:]
    private let nameQueue = DispatchQueue(label: "ru.netswarm.names", qos: .utility, attributes: .concurrent)
    private var pendingNames = Set<String>()
    private var nameCache: [String: (name: String?, expires: Date)] = [:]

    override init() {
        super.init()
        for type in ["_ssh._tcp.", "_http._tcp.", "_https._tcp.", "_workstation._tcp.", "_smb._tcp.",
                     "_device-info._tcp.", "_airplay._tcp.", "_rfb._tcp."] {
            let browser = NetServiceBrowser()
            browser.delegate = self
            browser.searchForServices(ofType: type, inDomain: "local.")
            browsers.append(browser)
        }
    }

    deinit {
        for browser in browsers { browser.stop() }
        for service in found.values {
            service.stopMonitoring()
            service.stop()
        }
    }

    var services: [[String: String]] {
        found.values.compactMap { service in
            guard let host = service.hostName else { return nil }
            let addresses = (service.addresses ?? []).compactMap(Self.numericAddress)
            var record = ["host": host, "name": service.name, "type": service.type, "addresses": addresses.joined(separator: ","),
                          "port": String(service.port), "source": "Bonjour"]
            if let txt = service.txtRecordData(), let data = NetService.dictionary(fromTXTRecord: txt)["model"],
               let model = String(data: data, encoding: .utf8), !model.isEmpty,
               model.utf8.count <= 100, model.rangeOfCharacter(from: .controlCharacters) == nil {
                record["model"] = model
            }
            return record
        }
    }

    var names: [String: String] {
        let now = Date()
        return nameCache.compactMapValues { $0.expires > now ? $0.name : nil }
    }

    func resolveNames(for hosts: [String]) {
        let now = Date()
        let candidates = Set(hosts).sorted {
            let left = nameCache[$0]?.expires ?? .distantPast
            let right = nameCache[$1]?.expires ?? .distantPast
            return left == right ? $0 < $1 : left < right
        }
        for host in candidates {
            if pendingNames.count >= 4 { break }
            guard IPv4Address(host) != nil, !pendingNames.contains(host), (nameCache[host]?.expires ?? .distantPast) <= now else { continue }
            pendingNames.insert(host)
            nameQueue.async { [weak self] in
                let output = try? runCommand(URL(fileURLWithPath: "/usr/bin/dscacheutil"),
                                             ["-q", "host", "-a", "ip_address", host], timeout: 2)
                let name = output.flatMap { Self.parseReverseName(String(decoding: $0.stdout, as: UTF8.self), host: host) }
                DispatchQueue.main.async { [weak self] in
                    self?.pendingNames.remove(host)
                    self?.nameCache[host] = (name, Date().addingTimeInterval(name == nil ? 60 : 120))
                }
            }
        }
    }

    static func parseReverseName(_ output: String, host: String) -> String? {
        guard let field = output.split(separator: "\n").first(where: { $0.hasPrefix("name:") }) else { return nil }
        let name = field.dropFirst("name:".count).trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !name.isEmpty, name != host, name.utf8.count <= 253,
              name.rangeOfCharacter(from: .controlCharacters.union(.whitespacesAndNewlines)) == nil else { return nil }
        return name
    }

    private static func numericAddress(_ address: Data) -> String? {
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let result = address.withUnsafeBytes { bytes -> Int32 in
            guard let base = bytes.baseAddress, bytes.count >= MemoryLayout<sockaddr>.size else { return EAI_FAIL }
            return getnameinfo(base.assumingMemoryBound(to: sockaddr.self), socklen_t(bytes.count),
                               &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST)
        }
        return result == 0 ? String(cString: host) : nil
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didFind service: NetService, moreComing: Bool) {
        let key = service.name + "|" + service.type + "|" + service.domain
        found[key] = service
        service.delegate = self
        service.resolve(withTimeout: 4)
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didRemove service: NetService, moreComing: Bool) {
        let key = service.name + "|" + service.type + "|" + service.domain
        if let resolved = found.removeValue(forKey: key) {
            resolved.stopMonitoring()
            resolved.stop()
        }
    }

    func netServiceDidResolveAddress(_ sender: NetService) {
        if ["_device-info._tcp.", "_airplay._tcp."].contains(sender.type) { sender.startMonitoring() }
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
    process.environment = environment ?? ProcessInfo.processInfo.environment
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

struct KeeneticIdentity {
    let model: String?
    let evidence: String

    static func read(_ response: String) -> KeeneticIdentity? {
        let normalized = response.replacingOccurrences(of: "\r\n", with: "\n")
        let boundary = normalized.range(of: "\n\n")
        let headers = boundary.map { String(normalized[..<$0.lowerBound]) } ?? normalized
        let page = boundary.map { String(normalized[$0.upperBound...]) } ?? ""
        let title = page.range(of: #"(?is)<title(?:\s[^>]*)?>\s*[^<>]{1,160}</title\s*>"#, options: .regularExpression)
            .map { String(page[$0]) } ?? ""
        let brandedTitle = title.range(of: #"(?i)\bKeenetic(?:OS)?\b"#, options: .regularExpression) != nil
        let brandedHeader = headers.range(of: #"(?im)^(?:server|www-authenticate):[^\n]*\bKeenetic(?:OS)?\b"#,
                                          options: .regularExpression) != nil
        let redirectsToKeenetic = headers.split(separator: "\n").contains { line in
            guard line.lowercased().hasPrefix("location:") else { return false }
            let destination = line.dropFirst("location:".count).trimmingCharacters(in: .whitespaces)
            return URL(string: destination)?.host?.lowercased() == "my.keenetic.net"
        }
        guard brandedTitle || brandedHeader || redirectsToKeenetic else { return nil }
        let model = title.range(of: #"(?i)\bKN-[0-9]{4}\b"#, options: .regularExpression).map { title[$0].uppercased() }
        let evidence = brandedTitle ? "Заголовок веб-панели" : brandedHeader ? "Заголовок HTTP" : "Адрес мастера Keenetic"
        return KeeneticIdentity(model: model, evidence: evidence)
    }
}

final class KeeneticSetupWindow: NSWindowController, NSWindowDelegate, WKNavigationDelegate {
    private let address: URL
    private let browser: WKWebView
    private let interface: String
    private let localIP: String
    private let onClose: () -> Void
    private let assistantQueue = DispatchQueue(label: "ru.netswarm.keenetic", qos: .userInitiated)
    private let taskField = NSTextField(string: "")
    private let loginField = NSTextField(string: "admin")
    private let portField = NSTextField(string: "22")
    private let execute = NSButton(title: "Выполнить", target: nil, action: nil)
    private let assistantStatus = NSTextField(wrappingLabelWithString: "")
    private var closed = false
    private var followedLocalAlias = false

    init(address: URL, identity: KeeneticIdentity, interface: String, localIP: String, onClose: @escaping () -> Void) {
        self.address = address
        self.interface = interface
        self.localIP = localIP
        self.onClose = onClose
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        browser = WKWebView(frame: .zero, configuration: config)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 920, height: 710),
                              styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        super.init(window: window)
        updateTitle(model: identity.model)
        let tabs = NSTabView(frame: .zero)
        let configuration = NSTabViewItem(identifier: "configuration")
        configuration.label = "Настройки Keenetic"
        configuration.view = browser
        tabs.addTabViewItem(configuration)
        let assistant = NSTabViewItem(identifier: "assistant")
        assistant.label = "ИИ-помощник"
        assistant.view = assistantView(evidence: identity.evidence)
        tabs.addTabViewItem(assistant)
        window.contentView = tabs
        window.minSize = NSSize(width: 545, height: 495)
        window.delegate = self
        window.center()
        browser.navigationDelegate = self
        browser.load(URLRequest(url: address, timeoutInterval: 12))
    }

    required init?(coder: NSCoder) { return nil }

    func windowWillClose(_ notification: Notification) {
        closed = true
        browser.stopLoading()
        onClose()
    }

    private func updateTitle(model: String?) {
        window?.title = ["Настройка Keenetic", model, address.host, "Ethernet \(interface)"].compactMap { $0 }.joined(separator: " · ")
    }

    private func assistantView(evidence: String) -> NSView {
        let content = NSView()
        let hint = NSTextField(wrappingLabelWithString:
            "Keenetic определён по веб-панели (\(evidence.lowercased())). Помощник читает модель, версию и описание, а также меняет описание после подтверждения.")
        let access = NSTextField(wrappingLabelWithString:
            "Для помощника включи SSH в KeeneticOS и настрой вход с ключом Mac. Первый вход и сверка отпечатка доступны через «SSH и веб-доступ» на карте.")
        hint.textColor = .secondaryLabelColor
        access.textColor = .secondaryLabelColor
        let credentials = NSStackView(views: [NSTextField(labelWithString: "SSH-логин"), loginField,
                                               NSTextField(labelWithString: "Порт"), portField])
        loginField.widthAnchor.constraint(equalToConstant: 145).isActive = true
        portField.widthAnchor.constraint(equalToConstant: 65).isActive = true
        taskField.placeholderString = "Покажи модель роутера или задай описание Lab-Router"
        taskField.setAccessibilityLabel("Задача помощнику")
        execute.target = self
        execute.action = #selector(launchAssistant)
        execute.bezelStyle = .rounded
        assistantStatus.isSelectable = true
        let stack = NSStackView(views: [hint, access, credentials, taskField, execute, assistantStatus])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 20),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -20),
            stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 18),
            stack.bottomAnchor.constraint(lessThanOrEqualTo: content.bottomAnchor, constant: -18),
            hint.widthAnchor.constraint(equalTo: stack.widthAnchor),
            access.widthAnchor.constraint(equalTo: stack.widthAnchor),
            taskField.widthAnchor.constraint(equalTo: stack.widthAnchor),
            assistantStatus.widthAnchor.constraint(equalTo: stack.widthAnchor)
        ])
        return content
    }

    @objc private func launchAssistant() {
        guard execute.isEnabled, !closed, let host = address.host else { return }
        let request = taskField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let login = loginField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let port = Int(portField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        let device = Device(id: UUID(), name: "Keenetic", host: host, user: login, port: port, web: nil)
        guard !request.isEmpty, request.count <= 800 else {
            assistantStatus.stringValue = "Укажи задачу длиной до 800 символов."
            return
        }
        guard device.isValid, !device.user.isEmpty else {
            assistantStatus.stringValue = "Проверь SSH-логин и порт от 1 до 65535."
            return
        }
        execute.isEnabled = false
        assistantStatus.stringValue = "Локальная модель разбирает задачу…"
        runAssistant(arguments: ["plan"], request: request) { [weak self] plan in
            guard let self else { return }
            do {
                let instruction = try plan.get()
                guard let action = instruction["action"] as? String, ["info", "set_description"].contains(action) else {
                    assistantFinished("Доступные задачи — прочитать модель и версию или изменить описание Keenetic.")
                    return
                }
                let connection = ["--host", host, "--bind", localIP, "--user", login, "--port", String(port)]
                assistantStatus.stringValue = "Читаю параметры Keenetic по SSH…"
                runAssistant(arguments: ["info"] + connection) { [weak self] readback in
                    guard let self else { return }
                    do {
                        let info = try readback.get()
                        if action == "set_description", let newValue = instruction["description"] as? String {
                            confirmDescription(newValue, info: info, connection: connection)
                        } else {
                            showAssistantInfo(info)
                        }
                    } catch { assistantFinished(error.localizedDescription) }
                }
            } catch { assistantFinished(error.localizedDescription) }
        }
    }

    private func confirmDescription(_ newValue: String, info: [String: Any], connection: [String]) {
        guard let window, let old = info["description"] as? String else {
            assistantFinished("Keenetic не вернул текущее описание.")
            return
        }
        if old == newValue {
            showAssistantInfo(info)
            return
        }
        let alert = NSAlert()
        alert.messageText = "Изменить описание Keenetic?"
        alert.informativeText = "\(address.host ?? "")\n\(old) → \(newValue)"
        alert.addButton(withTitle: "Применить и сохранить")
        alert.addButton(withTitle: "Отмена")
        alert.beginSheetModal(for: window) { [weak self] response in
            guard let self, !closed else { return }
            guard response == .alertFirstButtonReturn else {
                assistantFinished("Изменение отменено.")
                return
            }
            assistantStatus.stringValue = "Меняю описание и проверяю ответ Keenetic…"
            runAssistant(arguments: ["set_description"] + connection + ["--expected", old, "--description", newValue]) { [weak self] result in
                guard let self else { return }
                do { showAssistantInfo(try result.get()) }
                catch { assistantFinished(error.localizedDescription) }
            }
        }
    }

    private func showAssistantInfo(_ info: [String: Any]) {
        let model = info["model"] as? String
        updateTitle(model: model)
        let device = [info["device"] as? String, model].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
        var lines = [device, "KeeneticOS \(info["firmware"] as? String ?? "—")", "Описание · \(info["description"] as? String ?? "—")"]
        if info["changed"] as? Bool == true { lines.append("Описание изменено. Keenetic принял команду сохранения.") }
        assistantFinished(lines.joined(separator: "\n"))
    }

    private func assistantFinished(_ message: String) {
        assistantStatus.stringValue = message
        execute.isEnabled = true
    }

    private func runAssistant(arguments: [String], request: String? = nil,
                              completion: @escaping (Result<[String: Any], Error>) -> Void) {
        assistantQueue.async { [weak self] in
            guard let self, DispatchQueue.main.sync(execute: { !self.closed }) else { return }
            let result = Result { () throws -> [String: Any] in
                guard let script = Bundle.main.url(forResource: "keenetic_agent", withExtension: "py") else {
                    throw OperationError("Модуль помощника Keenetic отсутствует в сборке.")
                }
                var command = ["-B", script.path] + arguments
                var input: FileHandle?
                defer { try? input?.close() }
                if let request {
                    if let runtime = AgentRuntime.installed() {
                        command += ["--runtime", runtime.executable.path, "--weights", runtime.weights.path]
                    }
                    let pipe = Pipe()
                    input = pipe.fileHandleForReading
                    try pipe.fileHandleForWriting.write(contentsOf: Data(request.utf8))
                    try pipe.fileHandleForWriting.close()
                }
                let output = try runCommand(URL(fileURLWithPath: "/usr/bin/python3"), command,
                                            input: input, timeout: request == nil ? 34 : 85)
                guard output.status == 0 else {
                    let error = output.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                    throw OperationError(error.isEmpty ? "Помощник не получил результат." : String(error.prefix(650)))
                }
                guard let reply = try? JSONSerialization.jsonObject(with: output.stdout) as? [String: Any] else {
                    throw OperationError("Помощник вернул нечитаемый результат.")
                }
                return reply
            }
            DispatchQueue.main.async { [weak self] in
                guard let self, !closed else { return }
                completion(result)
            }
        }
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let url = action.request.url
        if !followedLocalAlias, action.targetFrame?.isMainFrame == true, action.request.httpMethod == "GET",
           let url, url.host?.lowercased() == "my.keenetic.net", ["http", "https"].contains(url.scheme ?? ""),
           url.user == nil, url.password == nil, var components = URLComponents(url: url, resolvingAgainstBaseURL: false) {
            components.host = address.host
            if let localURL = components.url {
                followedLocalAlias = true
                decisionHandler(.cancel)
                browser.load(URLRequest(url: localURL, timeoutInterval: 12))
                return
            }
        }
        let isRouter = url?.host == address.host && ["http", "https"].contains(url?.scheme ?? "") &&
            url?.user == nil && url?.password == nil
        decisionHandler(isRouter ? .allow : .cancel)
        if !isRouter && action.targetFrame?.isMainFrame == true {
            showError("Keenetic перенаправил на другой адрес. Для подключения укажи IPv4 устройства в NetSwarm.")
        }
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        if (error as NSError).code != NSURLErrorCancelled { showError(error.localizedDescription) }
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        if (error as NSError).code != NSURLErrorCancelled { showError(error.localizedDescription) }
    }

    private func showError(_ message: String) {
        guard let window, window.attachedSheet == nil else { return }
        let alert = NSAlert()
        alert.messageText = "Страница Keenetic не открылась"
        alert.informativeText = message
        alert.beginSheetModal(for: window)
    }
}

final class Desktop: NSObject, NSApplicationDelegate, WKScriptMessageHandler, WKNavigationDelegate {
    private let labQueue = DispatchQueue(label: "ru.netswarm.lab", qos: .userInitiated)
    private let probeQueue = DispatchQueue(label: "ru.netswarm.probes", qos: .userInitiated, attributes: .concurrent)
    private let ciscoQueue = DispatchQueue(label: "ru.netswarm.cisco", qos: .userInitiated)
    private let deviceKey = "netSwarmDevices"
    private let simulationKey = "netSwarmSimulation"
    private var discovery: Discovery?
    private var pathMonitor: NWPathMonitor?
    private var firstNetworkPath = true
    private var networkEpoch = 0
    private var neighborAddresses = Set<String>()
    private var lanSearch: LANSearch?
    private var lanSearchOffset: UInt64 = 0
    private var lldpSources: [String: LLDPSource] = [:]
    private let links = ["client-r1", "r1-r2", "r2-r4", "r1-r3", "r3-r4", "r4-server"]
    private let nodes = ["client", "r1", "r2", "r3", "r4", "server"]
    private var devices: [Device] = []
    private var selectedAgentInput: URL?
    private var agentReport: Data?
    private var agentBusy = false
    private var upkeepSnapshots: [URL] = []
    private var upkeepProfile: URL?
    private var upkeepSelection = UUID().uuidString
    private let upkeepProfileKey = "netSwarmUpkeepProfile"
    private let upkeepQueue = DispatchQueue(label: "ru.netswarm.upkeep-status", qos: .utility)
    private var defenderFile: URL?
    private var defenderReport: [String: Any]?
    private var defenderBusy = false
    private var protectionProfile = ProtectionProfile.load()
    private var keeneticRequest: String?
    private var keeneticWindow: KeeneticSetupWindow?
    private var window: NSWindow!
    private var web: WKWebView!
    private var dashboard: URL!

    func applicationDidFinishLaunching(_ notification: Notification) {
        if let path = UserDefaults.standard.string(forKey: upkeepProfileKey) {
            upkeepProfile = URL(fileURLWithPath: path)
        }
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
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        window.title = version.map { "NetSwarm " + $0 } ?? "NetSwarm"
        window.appearance = NSAppearance(named: .darkAqua)
        window.titlebarAppearsTransparent = true
        window.backgroundColor = NSColor(srgbRed: 20.0 / 255, green: 33.0 / 255, blue: 61.0 / 255, alpha: 1)
        window.minSize = NSSize(width: 565, height: 510)
        window.contentView = web
        window.center()
        window.makeKeyAndOrderFront(nil)
        web.loadFileURL(html, allowingReadAccessTo: html)
        monitorNetwork()
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let dashboardPage = action.request.url == dashboard && action.targetFrame?.isMainFrame == true
        let inlineDocument = action.request.url?.absoluteString == "about:srcdoc" && action.targetFrame?.isMainFrame == false
        decisionHandler(dashboardPage || inlineDocument ? .allow : .cancel)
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
        case "ciscoMAC", "ciscoInterfaces", "ciscoDescription":
            guard let key = UUID(uuidString: field("device", in: data)),
                  let device = devices.first(where: { $0.id == key }), !device.user.isEmpty else {
                throw OperationError("Выбери сохранённое подключение к Cisco с SSH-логином.")
            }
            var arguments: [String] = []
            if action == "ciscoDescription" {
                guard let interface = data["interface"] as? String, !interface.isEmpty, interface.utf8.count <= 96,
                      let expected = data["expected"] as? String, expected.utf8.count <= 240,
                      let description = data["description"] as? String, description.utf8.count <= 240,
                      [interface, expected, description].allSatisfy({ !$0.utf8.contains(0) }) else {
                    throw OperationError("Проверь выбранный интерфейс и описание.")
                }
                arguments = ["--operation", "description", "--interface=" + interface,
                             "--expected=" + expected, "--description=" + description]
            } else if action == "ciscoInterfaces" {
                arguments = ["--operation", "interfaces"]
            }
            requestCisco(device, action: action, arguments: arguments, id: id)
        case "agentSetup":
            reply(id, agentSetup())
        case "upkeepStatus", "upkeepLocal", "upkeepPick", "upkeepConnect":
            if action == "upkeepPick" {
                chooseUpkeepSnapshot(id: id)
            } else if action == "upkeepConnect" {
                chooseUpkeepProfile(id: id)
            } else {
                if action == "upkeepLocal" {
                    upkeepSnapshots.removeAll()
                    setUpkeepProfile(nil)
                }
                readUpkeepStatus(id: id)
            }
        case "defenderProfile":
            try handleDefender(action, data: data, id: id)
        case "defenderLAN", "defenderFirewall", "defenderLive", "defenderTransit", "defenderPick", "defenderRouter", "defenderSaveProfile",
             "defenderRefresh", "defenderSegments", "defenderApply", "defenderRollback", "defenderPriority", "defenderSave", "defenderSaveHTML":
            guard !defenderBusy else { throw OperationError("Защитный агент уже обрабатывает запрос.") }
            try handleDefender(action, data: data, id: id)
        case "duelReplay":
            let match = field("match", in: data)
            guard ["history", "control"].contains(match),
                  let template = Bundle.main.url(forResource: "duel", withExtension: "html", subdirectory: "duel"),
                  let replay = Bundle.main.url(forResource: match, withExtension: "json", subdirectory: "duel") else {
                throw OperationError("Запись поединка отсутствует в NetSwarm.app.")
            }
            let html = try String(contentsOf: template, encoding: .utf8)
            let payload = try String(contentsOf: replay, encoding: .utf8).replacingOccurrences(of: "<", with: "\\u003c")
            reply(id, ["html": html.replacingOccurrences(of: "__DUEL_REPORT__", with: payload)])
        case "agentPick", "agentExample", "agentRun", "agentSave":
            guard !agentBusy else { throw OperationError("Анализ уже выполняется.") }
            switch action {
            case "agentPick":
                chooseAgentInput(id: id)
            case "agentExample":
                selectedAgentInput = nil
                agentReport = nil
                reply(id, agentSetup())
            case "agentRun":
                try runAgents(mode: field("mode", in: data), id: id)
            default:
                try saveAgentReport(id: id)
            }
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
            monitorNetwork()
            reply(id, ["ok": true])
        case "stopDiscovery":
            discovery = nil
            reply(id, ["ok": true])
        case "discover":
            readNeighbors(discovery?.services ?? [], epoch: networkEpoch, id: id)
        case "searchLAN":
            try searchLAN(id: id)
        case "stopLANSearch":
            stopLANSearch()
            reply(id, ["ok": true])
        case "pingNeighbor":
            let host = field("host", in: data)
            let device = Device(id: UUID(), name: "Сосед", host: host, user: "", port: 22, web: nil)
            guard neighborAddresses.contains(host), device.isValid else {
                throw OperationError("Адрес больше не виден в таблице соседей Mac.")
            }
            checkPing(device, id: id)
        case "addLLDP":
            let source = LLDPSource(host: field("host", in: data), version: field("version", in: data),
                                    user: field("user", in: data), auth: data["auth"] as? String ?? "",
                                    privacy: data["privacy"] as? String ?? "", community: data["community"] as? String ?? "")
            guard source.isValid else {
                let message = source.version == "2c" ? "Проверь IPv4 и строку community без пробелов, кавычек, # и обратной косой черты."
                    : "Проверь IPv4, имя пользователя и ключи SNMP. Используй пароли от 8 символов без пробелов, кавычек, # и обратной косой черты."
                throw OperationError(message)
            }
            guard lldpSources.count < 8 || lldpSources[source.host] != nil else {
                throw OperationError("Можно подключить до восьми источников LLDP.")
            }
            lldpSources[source.host] = source
            reply(id, ["ok": true])
        case "removeLLDP":
            lldpSources.removeValue(forKey: field("host", in: data))
            reply(id, ["ok": true])
        case "lldp":
            let sources = lldpSources.values.sorted { $0.host < $1.host }
            probeQueue.async { [self] in
                reply(id, LLDP.topology(sources.map(LLDP.read)))
            }
        case "addDevice", "managementSSH", "managementCisco":
            let device = Device(id: UUID(), name: field("name", in: data), host: field("host", in: data),
                                user: field("user", in: data), port: Int(field("port", in: data)) ?? 0,
                                web: action == "addDevice" ? field("web", in: data) : nil)
            guard device.isValid else {
                throw OperationError("Проверь имя, IP или DNS-адрес, SSH-логин и порт от 1 до 65535.")
            }
            if action == "managementSSH" {
                try openSSH(device, id: id)
            } else if action == "managementCisco" {
                guard !device.user.isEmpty else { throw OperationError("Укажи SSH-логин для Cisco.") }
                if let saved = devices.first(where: {
                    $0.host.caseInsensitiveCompare(device.host) == .orderedSame &&
                    $0.user == device.user && $0.port == device.port
                }) {
                    reply(id, ["devices": try encodedDevices(devices), "addedDevice": saved.id.uuidString])
                } else {
                    try saveDevices(devices + [device], id: id, added: device.id)
                }
            } else {
                try saveDevices(devices + [device], id: id, added: device.id)
            }
        case "managementWeb":
            let input = field("url", in: data)
            let invalidCharacters = CharacterSet.whitespacesAndNewlines.union(.controlCharacters)
            guard input.utf8.count <= 2048, input.rangeOfCharacter(from: invalidCharacters) == nil,
                  let address = URLComponents(string: input), let scheme = address.scheme?.lowercased(),
                  ["https", "http"].contains(scheme), let host = address.host, !host.isEmpty,
                  address.user == nil, address.password == nil,
                  address.port.map({ (1...65535).contains($0) }) ?? true, let url = address.url else {
                throw OperationError("Укажи адрес веб-панели с https:// или http://, без логина и пароля в адресе.")
            }
            try openBrowser(url, id: id)
        case "routerSetup":
            try openKeeneticSetup(field("host", in: data), id: id)
        case "cancelRouterSetup":
            keeneticRequest = nil
            reply(id, ["ok": true])
        case "removeDevice", "ping", "ssh", "web":
            guard let value = data["device"] as? String, let key = UUID(uuidString: value),
                  let device = devices.first(where: { $0.id == key }) else {
                throw OperationError("Устройство не найдено.")
            }
            switch action {
            case "removeDevice":
                try saveDevices(devices.filter { $0.id != key }, id: id)
            case "ssh":
                try openSSH(device, id: id)
            case "web":
                guard let scheme = device.web, !scheme.isEmpty else {
                    throw OperationError("Веб-интерфейс не указан.")
                }
                var address = URLComponents()
                address.scheme = scheme
                address.host = device.ipv6 ? "[" + device.host + "]" : device.host
                guard let url = address.url else { throw OperationError("Не удалось разобрать адрес веб-интерфейса.") }
                try openBrowser(url, id: id)
            default:
                checkPing(device, id: id)
            }
        default:
            throw OperationError("Действие не поддерживается.")
        }
    }

    private var agentInput: URL? {
        selectedAgentInput ?? Bundle.main.resourceURL?.appendingPathComponent("agent-example", isDirectory: true)
    }

    private func requestCisco(_ device: Device, action: String, arguments: [String], id: String) {
        let epoch = networkEpoch
        ciscoQueue.async { [weak self] in
            guard let self else { return }
            let stillSelected = DispatchQueue.main.sync {
                self.networkEpoch == epoch && self.devices.contains { $0.id == device.id }
            }
            guard stillSelected else {
                DispatchQueue.main.async {
                    self.reply(id, ["error": "Сеть или список подключений изменились. Выбери устройство заново."])
                }
                return
            }
            let result: [String: Any]
            do {
                guard let script = Bundle.main.url(forResource: "cisco_switch", withExtension: "py") else {
                    throw OperationError("Модуль Cisco отсутствует в сборке NetSwarm.")
                }
                let output: CommandOutput
                do {
                    output = try runCommand(URL(fileURLWithPath: "/usr/bin/python3"),
                                            ["-B", script.path, "--host", device.host, "--user", device.user,
                                             "--port", String(device.port)] + arguments, timeout: 34)
                } catch {
                    if action == "ciscoDescription" {
                        throw OperationError("Изменение не подтверждено. Перечитай интерфейсы перед повтором. " + error.localizedDescription)
                    }
                    throw error
                }
                guard output.status == 0 else {
                    let detail = output.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                    throw OperationError(detail.isEmpty ? "Cisco не вернул результат. Перечитай данные устройства." : String(detail.prefix(700)))
                }
                guard let report = try? JSONSerialization.jsonObject(with: output.stdout) as? [String: Any],
                      report["checkedAt"] is String else {
                    throw OperationError("Ответ Cisco не удалось разобрать.")
                }
                if action == "ciscoMAC" {
                    guard report["entries"] is [[String: Any]], report["raw"] is String, report["recognized"] is Bool else {
                        throw OperationError("Ответ Cisco не содержит таблицы MAC.")
                    }
                } else {
                    guard report["interfaces"] is [[String: Any]], report["unparsed"] is Int, report["canEdit"] is Bool else {
                        throw OperationError("Ответ Cisco не содержит списка интерфейсов. Перечитай данные устройства.")
                    }
                }
                result = ["report": report]
            } catch {
                result = ["error": error.localizedDescription]
            }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                guard self.networkEpoch == epoch else {
                    self.reply(id, ["error": "Сеть Mac сменилась. Перечитай данные после подключения к стенду."])
                    return
                }
                self.reply(id, result)
            }
        }
    }

    private func agentSetup() -> [String: Any] {
        ["input": selectedAgentInput?.lastPathComponent ?? "Пример Lima · Смена маршрута",
         "example": selectedAgentInput == nil,
         "model": AgentRuntime.installed() != nil ? "Qwen 3B · локальный запуск" : "llama-server · 127.0.0.1:11435"]
    }

    private func chooseUpkeepSnapshot(id: String) {
        let panel = NSOpenPanel()
        panel.message = "Выбери один или несколько JSON-файлов состояния устройств NetSwarm."
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = true
        panel.directoryURL = upkeepSnapshots.first?.deletingLastPathComponent()
        panel.beginSheetModal(for: window) { [weak self] response in
            guard let self else { return }
            guard response == .OK, !panel.urls.isEmpty else {
                reply(id, ["cancelled": true])
                return
            }
            upkeepSnapshots = panel.urls
            setUpkeepProfile(nil)
            readUpkeepStatus(id: id)
        }
    }

    private func setUpkeepProfile(_ profile: URL?) {
        upkeepProfile = profile
        upkeepSelection = UUID().uuidString
        UserDefaults.standard.set(profile?.path, forKey: upkeepProfileKey)
    }

    private func chooseUpkeepProfile(id: String) {
        let panel = NSOpenPanel()
        panel.message = "Выбери профиль наблюдателя mac.json для узла обмена NetSwarm."
        panel.allowedContentTypes = [.json]
        panel.directoryURL = upkeepProfile?.deletingLastPathComponent()
        panel.beginSheetModal(for: window) { [weak self] response in
            guard let self else { return }
            guard response == .OK, let profile = panel.url else {
                reply(id, ["cancelled": true])
                return
            }
            setUpkeepProfile(profile)
            readUpkeepStatus(id: id)
        }
    }

    private func readUpkeepStatus(id: String) {
        let profile = upkeepProfile
        let selected = upkeepSnapshots
        let selection = upkeepSelection
        upkeepQueue.async { [weak self] in
            guard let self else { return }
            var evidence = upkeepEvidence(profile: profile, selected: selected)
            evidence["selection"] = selection
            reply(id, evidence)
        }
    }

    private func upkeepEvidence(profile: URL?, selected: [URL]) -> [String: Any] {
        if let profile { return upkeepNetwork(profile: profile) }
        let local = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/NetSwarm/Upkeep/status.json")
        let files = selected.isEmpty ? [local] : selected
        let records = files.enumerated().map { index, file in
            var record = upkeepRecord(file: file, name: selected.isEmpty ? "Этот Mac" : file.lastPathComponent)
            record["sourceID"] = String(index)
            return record
        }
        return ["records": records, "local": selected.isEmpty]
    }

    private func upkeepNetwork(profile: URL) -> [String: Any] {
        var result: [String: Any] = ["network": true, "local": false]
        do {
            guard let script = Bundle.main.url(forResource: "netwire", withExtension: "py") else {
                throw OperationError("NetSwarm не нашёл модуль обмена.")
            }
            let output = try runCommand(URL(fileURLWithPath: "/usr/bin/python3"),
                                        ["-B", script.path, "observe", "--profile", profile.path], timeout: 11)
            guard output.status == 0 else {
                let detail = output.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                throw OperationError(detail.isEmpty ? "Узел обмена не ответил." : String(detail.suffix(500)))
            }
            guard let report = try JSONSerialization.jsonObject(with: output.stdout) as? [String: Any],
                  let records = report["records"] as? [[String: Any]],
                  let timeline = report["timeline"] as? [[String: Any]], let relay = report["relay"] as? String else {
                throw OperationError("Узел обмена вернул неполное состояние.")
            }
            result["records"] = records
            result["timeline"] = timeline
            result["relay"] = relay
        } catch {
            result["error"] = "Обмен недоступен. \(error.localizedDescription)"
        }
        return result
    }

    private func upkeepRecord(file: URL, name: String) -> [String: Any] {
        do {
            let attributes = try file.resourceValues(forKeys: [.isRegularFileKey])
            guard attributes.isRegularFile == true else { throw OperationError("Ожидался обычный JSON-файл.") }
            let handle = try FileHandle(forReadingFrom: file)
            defer { try? handle.close() }
            let limit = 16 * 1024
            let data = try handle.read(upToCount: limit + 1) ?? Data()
            guard data.count <= limit,
                  let snapshot = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  snapshot["schema"] as? Int == 1,
                  let heartbeat = snapshot["heartbeat_at"] as? Double, heartbeat.isFinite,
                  let ttl = snapshot["heartbeat_ttl_s"] as? Double, (1...300).contains(ttl),
                  let lifecycle = snapshot["lifecycle"] as? String, ["running", "stopped"].contains(lifecycle),
                  snapshot["device"] is String, snapshot["target"] is String,
                  snapshot["starts"] is Int, snapshot["pid"] is Int else {
                throw OperationError("Файл состояния агента имеет неподдерживаемый формат.")
            }
            return ["source": name, "snapshot": snapshot]
        } catch {
            let failure = error as NSError
            if failure.domain == NSCocoaErrorDomain, [NSFileNoSuchFileError, NSFileReadNoSuchFileError].contains(failure.code) {
                return ["source": name]
            }
            return ["source": name, "error": error.localizedDescription]
        }
    }

    private func chooseAgentInput(id: String) {
        let panel = NSOpenPanel()
        panel.message = "Выбери журнал JSONL или папку прогона с файлом probes.jsonl."
        panel.canChooseDirectories = true
        panel.canChooseFiles = true
        panel.allowsMultipleSelection = false
        if let jsonLines = UTType(filenameExtension: "jsonl") { panel.allowedContentTypes = [jsonLines] }
        panel.directoryURL = selectedAgentInput?.deletingLastPathComponent() ?? projectFolders().map {
            $0.appendingPathComponent("outputs/NetSwarm/results", isDirectory: true)
        }.first { FileManager.default.fileExists(atPath: $0.path) }
        panel.beginSheetModal(for: window) { [weak self] response in
            guard let self else { return }
            guard response == .OK, let selection = panel.url else {
                reply(id, ["cancelled": true])
                return
            }
            var isDirectory: ObjCBool = false
            let fm = FileManager.default
            guard fm.fileExists(atPath: selection.path, isDirectory: &isDirectory),
                  fm.isReadableFile(atPath: (isDirectory.boolValue ? selection.appendingPathComponent("probes.jsonl") : selection).path) else {
                reply(id, ["error": "Журнал HTTP-проб недоступен."])
                return
            }
            selectedAgentInput = selection
            agentReport = nil
            reply(id, agentSetup())
        }
    }

    private func runAgents(mode: String, id: String) throws {
        guard ["rules", "single", "team"].contains(mode), let input = agentInput,
              let bridge = Bundle.main.url(forResource: "agent_bridge", withExtension: "py") else {
            throw OperationError("Выбери журнал и режим анализа.")
        }
        agentBusy = true
        agentReport = nil
        let userSelected = selectedAgentInput != nil
        var arguments = ["--mode", mode]
        if mode != "rules", let runtime = AgentRuntime.installed() {
            arguments += ["--runtime", runtime.executable.path, "--weights", runtime.weights.path]
        }
        let command = arguments
        probeQueue.async { [self] in
            let result: Result<([String: Any], Data), Error> = Result {
                let staging = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
                defer { try? FileManager.default.removeItem(at: staging) }
                let source = userSelected ? try snapshotAgentInput(input, to: staging) : input
                let output = try runCommand(URL(fileURLWithPath: "/usr/bin/python3"),
                                            ["-B", bridge.path, source.path] + command, timeout: 110)
                guard output.status == 0 else {
                    let detail = output.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                    throw OperationError(detail.isEmpty ? "Анализ завершился с ошибкой." : String(detail.suffix(650)))
                }
                guard let report = try JSONSerialization.jsonObject(with: output.stdout) as? [String: Any] else {
                    throw OperationError("Не удалось прочитать отчёт агентов.")
                }
                return (report, output.stdout)
            }
            DispatchQueue.main.async { [self] in
                agentBusy = false
                switch result {
                case .success(let (report, data)):
                    agentReport = data
                    reply(id, ["report": report])
                case .failure(let error):
                    reply(id, ["error": error.localizedDescription])
                }
            }
        }
    }

    private func snapshotAgentInput(_ input: URL, to folder: URL) throws -> URL {
        let fm = FileManager.default
        try fm.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let isDirectory = try input.resourceValues(forKeys: [.isDirectoryKey]).isDirectory == true
        let journal = isDirectory ? input.appendingPathComponent("probes.jsonl") : input
        try Data(contentsOf: journal, options: .mappedIfSafe).write(to: folder.appendingPathComponent("probes.jsonl"))
        if isDirectory {
            for file in ["route-before.txt", "route-backup.txt", "route-after.txt"] {
                let snapshot = input.appendingPathComponent(file)
                if fm.fileExists(atPath: snapshot.path) {
                    try Data(contentsOf: snapshot).write(to: folder.appendingPathComponent(file))
                }
            }
        }
        return folder
    }

    private func saveAgentReport(id: String) throws {
        guard let report = agentReport else { throw OperationError("Сначала запусти анализ.") }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "NetSwarm-анализ.json"
        panel.beginSheetModal(for: window) { [weak self] response in
            guard let self else { return }
            guard response == .OK, let destination = panel.url else {
                reply(id, ["cancelled": true])
                return
            }
            do {
                try report.write(to: destination, options: .atomic)
                reply(id, ["saved": destination.lastPathComponent])
            } catch {
                reply(id, ["error": error.localizedDescription])
            }
        }
    }

    private func handleDefender(_ action: String, data: [String: Any], id: String) throws {
        switch action {
        case "defenderProfile", "defenderSaveProfile":
            let saving = action == "defenderSaveProfile"
            if saving {
                guard let fields = data["profile"] as? [String: Any],
                      let decoded = try? JSONDecoder().decode(ProtectionProfile.self, from: JSONSerialization.data(withJSONObject: fields)) else {
                    throw OperationError("Проверь параметры профиля защиты.")
                }
                let profile = try decoded.validated()
                UserDefaults.standard.set(try JSONEncoder().encode(profile), forKey: ProtectionProfile.storageKey)
                protectionProfile = profile
                defenderReport = nil
            }
            let profile = try JSONSerialization.jsonObject(with: JSONEncoder().encode(protectionProfile))
            reply(id, ["profile": profile, "profileSaved": saving])
        case "defenderLAN":
            runLANDefender(id: id)
        case "defenderTransit":
            try runTransitDefender(id: id)
        case "defenderSegments":
            guard field("selection", in: data) == upkeepSelection, let allowed = data["allowed"] as? Bool else {
                throw OperationError("Источник показаний сменился. Обнови список агентов.")
            }
            let review = SegmentReview(control: field("control", in: data), tested: field("tested", in: data), allowAccess: allowed)
            runSegmentDefender(review, id: id)
        case "defenderFirewall":
            guard defenderReport?["source"] as? String == "lan" else {
                throw OperationError("Сначала проверь Mac.")
            }
            let settings: String
            if #available(macOS 13, *) {
                settings = "x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall"
            } else {
                settings = "x-apple.systempreferences:com.apple.preference.security?Firewall"
            }
            guard let url = URL(string: settings), NSWorkspace.shared.open(url) else {
                throw OperationError("Открой «Брандмауэр» в настройках macOS.")
            }
            reply(id, ["ok": true])
        case "defenderPick", "defenderRouter":
            let router = action == "defenderRouter"
            let panel = NSOpenPanel()
            panel.message = router ? "Выбери выгрузку настроек OpenWrt firewall в формате UCI." : "Выбери файл топологии Containerlab."
            if !router { panel.allowedContentTypes = ["yml", "yaml"].compactMap { UTType(filenameExtension: $0) } + [.json] }
            panel.directoryURL = defenderFile?.deletingLastPathComponent()
            defenderBusy = true
            panel.beginSheetModal(for: window) { [weak self] response in
                guard let self else { return }
                defenderBusy = false
                guard response == .OK, let source = panel.url else { reply(id, ["cancelled": true]); return }
                if router {
                    runRouterDefender(source, id: id)
                } else {
                    runDefender(["audit", source.path], id: id, source: source)
                }
            }
        case "defenderLive", "defenderRefresh":
            let source = action == "defenderRefresh" ? defenderReport?["source"] as? String : nil
            if source == "lan" {
                runLANDefender(id: id)
            } else if source == "transit" {
                try runTransitDefender(id: id)
            } else if source == "segments" {
                throw OperationError("Повтори проверку в форме доступа между сегментами.")
            } else if source == "router", let file = defenderFile {
                runRouterDefender(file, id: id)
            } else if source == "file", let file = defenderFile {
                runDefender(["audit", file.path], id: id, source: file)
            } else {
                guard let lab = Lab.installed() else { throw OperationError("Lima со стендом NetSwarm не найдена.") }
                runDefender(["live", lab.executable.path, lab.home.path], id: id)
            }
        case "defenderApply", "defenderRollback":
            let apply = action == "defenderApply"
            guard let file = defenderFile, defenderReport?[apply ? "canApply" : "canRollback"] as? Bool == true,
                  let fingerprint = defenderReport?["fingerprint"] as? String else {
                throw OperationError("Сначала проверь файл топологии.")
            }
            let alert = NSAlert()
            alert.messageText = apply ? "Применить исправления к \(file.lastPathComponent)?" : "Восстановить \(file.lastPathComponent)?"
            alert.informativeText = apply
                ? "Агент ограничит показанные в отчёте порты адресом localhost и сохранит резервную копию. При следующем развёртывании клиенты с других устройств потеряют доступ к этим портам."
                : "Агент восстановит исходное содержимое файла из резервной копии."
            alert.addButton(withTitle: apply ? "Применить" : "Восстановить")
            alert.addButton(withTitle: "Отмена").keyEquivalent = "\u{1b}"
            defenderBusy = true
            alert.beginSheetModal(for: window) { [weak self] response in
                guard let self else { return }
                defenderBusy = false
                guard response == .alertFirstButtonReturn else { reply(id, ["cancelled": true]); return }
                runDefender([apply ? "apply" : "rollback", file.path, fingerprint], id: id, source: file)
            }
        case "defenderPriority":
            guard let findings = defenderReport?["findings"] as? [[String: Any]], !findings.isEmpty else {
                throw OperationError("Запусти проверку с замечаниями.")
            }
            var summary: [String: Int] = [:]
            for item in findings {
                if let rule = item["rule"] as? String { summary[rule, default: 0] += 1 }
            }
            let input = String(decoding: try JSONEncoder().encode(summary), as: UTF8.self)
            runDefender(["explain", input], id: id)
        default:
            guard let report = defenderReport else { throw OperationError("Сначала запусти проверку.") }
            let html = action == "defenderSaveHTML"
            let contents: Data
            if html {
                guard let markup = data["html"] as? String, markup.hasPrefix("<!doctype html>"), markup.utf8.count <= 2_000_000 else {
                    throw OperationError("Не удалось создать HTML-отчёт.")
                }
                contents = Data(markup.utf8)
            } else {
                contents = try JSONSerialization.data(withJSONObject: report, options: [.prettyPrinted, .sortedKeys])
            }
            let panel = NSSavePanel()
            panel.allowedContentTypes = [html ? .html : .json]
            panel.nameFieldStringValue = html ? "NetSwarm-защита.html" : "NetSwarm-защита.json"
            defenderBusy = true
            panel.beginSheetModal(for: window) { [weak self] response in
                guard let self else { return }
                defenderBusy = false
                guard response == .OK, let path = panel.url else { reply(id, ["cancelled": true]); return }
                do {
                    try contents.write(to: path, options: .atomic)
                    reply(id, ["saved": path.lastPathComponent])
                } catch {
                    reply(id, ["error": error.localizedDescription])
                }
            }
        }
    }

    private func runTransitDefender(id: String) throws {
        guard let lab = Lab.installed() else { throw OperationError("Lima со стендом NetSwarm не найдена.") }
        runDefender(["transit", lab.executable.path, lab.home.path], id: id)
    }

    private func runSegmentDefender(_ review: SegmentReview, id: String) {
        let selection = upkeepSelection
        let profile = upkeepProfile
        let selected = upkeepSnapshots
        defenderBusy = true
        upkeepQueue.async { [self] in
            let result = Result { try review.report(upkeepEvidence(profile: profile, selected: selected)) }
            DispatchQueue.main.async { [self] in
                defenderBusy = false
                guard selection == upkeepSelection else {
                    reply(id, ["error": "Источник показаний сменился. Обнови список агентов."])
                    return
                }
                switch result {
                case .success(let report):
                    defenderFile = nil
                    defenderReport = report
                    reply(id, ["report": report])
                case .failure(let error):
                    reply(id, ["error": error.localizedDescription])
                }
            }
        }
    }

    private func runRouterDefender(_ source: URL, id: String) {
        do {
            let zones = String(decoding: try JSONEncoder().encode(protectionProfile.zones), as: UTF8.self)
            runDefender(["router", source.path, zones], id: id, source: source)
        } catch {
            reply(id, ["error": "Не удалось прочитать группы зон защиты."])
        }
    }

    private func runDefender(_ arguments: [String], id: String, source: URL? = nil) {
        guard let script = Bundle.main.url(forResource: "defender", withExtension: "py") else {
            reply(id, ["error": "Защитный агент отсутствует в NetSwarm.app."])
            return
        }
        let lanEpoch = arguments.first == "explain" && defenderReport?["source"] as? String == "lan" ? networkEpoch : nil
        defenderBusy = true
        probeQueue.async { [self] in
            let result: Result<[String: Any], Error> = Result {
                let output = try runCommand(URL(fileURLWithPath: "/usr/bin/python3"),
                                            ["-B", script.path] + arguments, timeout: 50)
                guard output.status == 0 else {
                    let detail = output.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                    throw OperationError(detail.isEmpty ? "Защитный агент завершился с ошибкой." : String(detail.suffix(650)))
                }
                guard let report = try JSONSerialization.jsonObject(with: output.stdout) as? [String: Any] else {
                    throw OperationError("Отчёт защитного агента недоступен.")
                }
                return report
            }
            DispatchQueue.main.async { [self] in
                defenderBusy = false
                if let lanEpoch, lanEpoch != networkEpoch {
                    reply(id, ["error": "Сеть сменилась. Запусти проверку заново."])
                    return
                }
                switch result {
                case .success(let report):
                    if arguments.first == "explain" {
                        defenderReport?["modelPriority"] = report
                    } else {
                        defenderFile = source
                        defenderReport = report
                    }
                    reply(id, ["report": defenderReport ?? report])
                case .failure(let error):
                    reply(id, ["error": error.localizedDescription])
                }
            }
        }
    }

    private func runLANDefender(id: String) {
        monitorNetwork()
        let epoch = networkEpoch
        let browse = discovery ?? Discovery()
        let browseDelay: TimeInterval = discovery == nil ? 1.5 : 0
        let webDevices = devices.filter { $0.web == "http" || $0.web == "https" }
        let snmpVersions = lldpSources.mapValues(\.version)
        let profile = protectionProfile
        defenderBusy = true
        DispatchQueue.main.asyncAfter(deadline: .now() + browseDelay) { [self] in
            guard epoch == networkEpoch else {
                defenderBusy = false
                reply(id, ["error": "Сеть сменилась. Запусти проверку заново."])
                return
            }
            let services = browse.services
            probeQueue.async { [self] in
                let local = localAddresses()
                let neighbors = collectNeighbors(services, local: local)
                let report = lanProtectionReport(local: local, neighbors: neighbors, webDevices: webDevices,
                                                 snmpVersions: snmpVersions, profile: profile)
                DispatchQueue.main.async { [self] in
                    defenderBusy = false
                    guard epoch == networkEpoch else {
                        reply(id, ["error": "Сеть сменилась. Запусти проверку заново."])
                        return
                    }
                    guard !local.isEmpty else {
                        reply(id, ["error": "Mac не видит активного локального подключения."])
                        return
                    }
                    defenderFile = nil
                    defenderReport = report
                    reply(id, ["report": report])
                }
            }
        }
    }

    private func lanProtectionReport(local: [[String: String]], neighbors: [[String: String]],
                                     webDevices: [Device], snmpVersions: [String: String], profile: ProtectionProfile) -> [String: Any] {
        let interfaces = Set(local.compactMap { $0["interface"] }).sorted()
        let macHosts = Set(local.compactMap { $0["host"] })
        var seen = Set<String>()
        let peers = neighbors.filter { row in
            guard row["role"] != "local", let host = row["host"], !macHosts.contains(host) else { return false }
            return seen.insert(neighborKey(row) ?? host).inserted
        }.sorted { ($0["host"] ?? "", $0["interface"] ?? "") < ($1["host"] ?? "", $1["interface"] ?? "") }
        let observedNames = Set(peers.compactMap { $0["host"]?.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")) })
        func here(_ host: String) -> Bool {
            if let address = IPv4Address(host), local.contains(where: { sameIPv4Subnet(address, $0) }) { return true }
            return observedNames.contains(host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")))
        }
        var findings: [[String: String]] = []
        var checks: [[String: String]] = []
        func add(_ node: String, _ rule: String, _ title: String, _ evidence: String, _ advice: String, level: String = "warning") {
            findings.append(["node": node, "rule": rule, "title": title, "evidence": evidence, "advice": advice, "level": level])
        }
        func check(_ id: String, _ title: String, _ expected: String, _ actual: String, _ status: String, _ evidence: String) {
            checks.append(["id": id, "title": title, "expected": expected, "actual": actual, "status": status, "evidence": evidence])
        }

        func firewallOutput(_ option: String) -> String {
            guard let result = try? runCommand(URL(fileURLWithPath: "/usr/libexec/ApplicationFirewall/socketfilterfw"),
                                               [option], timeout: 3), result.status == 0 else { return "" }
            return String(decoding: result.stdout, as: UTF8.self).lowercased()
        }
        func firewallFlag(_ line: String) -> Bool? {
            switch line.split(whereSeparator: \.isWhitespace).last?.trimmingCharacters(in: .punctuationCharacters) {
            case "on", "enabled": return true
            case "off", "disabled": return false
            default: return nil
            }
        }
        func flagDescription(_ value: Bool?) -> String {
            guard let value else { return "Нет данных" }
            return value ? "Включено" : "Выключено"
        }
        let firewallState: String
        switch firewallOutput("--getglobalstate") {
        case let output where output.contains("(state = 0)"): firewallState = "off"
        case let output where ["(state = 1)", "(state = 2)"].contains(where: output.contains): firewallState = "on"
        default: firewallState = "unknown"
        }
        let firewallValues = ["on": "Включён", "off": "Выключен (0)", "unknown": "Состояние не получено"]
        let firewallResults = ["on": "pass", "off": "attention", "unknown": "unknown"]
        check("mac_firewall", "Брандмауэр macOS", "Брандмауэр включён.", firewallValues[firewallState] ?? "Состояние не получено",
              firewallResults[firewallState] ?? "unknown", "Состояние Application Firewall на Mac")
        if firewallState == "off" {
            add("Этот Mac", "mac_firewall", "Брандмауэр macOS выключен", "Состояние брандмауэра · 0",
                "Открой настройки брандмауэра, включи его и нажми «Перепроверить». Проверь доступ к нужным сервисам.", level: "high")
        }

        let stealth = firewallFlag(firewallOutput("--getstealthmode"))
        let stealthResult: String
        if stealth == nil || (profile.requireStealth && firewallState == "unknown") {
            stealthResult = "unknown"
        } else if profile.requireStealth {
            stealthResult = stealth == true && firewallState == "on" ? "pass" : "attention"
        } else {
            stealthResult = "observed"
        }
        let stealthActual = flagDescription(stealth) + (firewallState == "off" ? " · Брандмауэр выключен" : "")
        check("mac_stealth", "Скрытый режим Mac", profile.requireStealth ? "Скрытый режим и брандмауэр включены." : "Профиль фиксирует состояние режима.",
              stealthActual, stealthResult, "Настройка stealth mode в Application Firewall")
        if stealthResult == "attention" {
            add("Этот Mac", "mac_stealth", "Скрытый режим не соответствует профилю", stealthActual,
                "Сверь профиль и включи скрытый режим в настройках брандмауэра, если он нужен в этой сети.")
        }

        let signed = firewallOutput("--getallowsigned").split(separator: "\n").map(String.init)
        let builtInApps = signed.first(where: { $0.contains("built-in") }).flatMap(firewallFlag)
        let downloadedApps = signed.first(where: { $0.contains("downloaded") }).flatMap(firewallFlag)
        let appResult = downloadedApps == nil ? "unknown" : profile.restrictDownloadedApps ? (downloadedApps == false ? "pass" : "attention") : "observed"
        let appActual = "Встроенные — \(flagDescription(builtInApps)) · загруженные — \(flagDescription(downloadedApps))"
        check("mac_signed_apps", "Автоматические исключения для приложений",
              profile.restrictDownloadedApps ? "Автоматическое разрешение для загруженных подписанных приложений отключено." : "Профиль фиксирует состояние исключений.",
              appActual, appResult, "Системные настройки Application Firewall. Индивидуальные разрешения приложений проверяются отдельно.")
        if appResult == "attention" {
            add("Этот Mac", "mac_signed_apps", "Профиль ограничивает автоматические исключения", appActual,
                "Сверь настройки автоматических разрешений и явные исключения для нужных приложений.")
        }

        let blockAll = firewallFlag(firewallOutput("--getblockall"))
        check("mac_block_all", "Блокировка всех входящих подключений", "Критерий зависит от назначения Mac. Профиль фиксирует состояние.",
              flagDescription(blockAll), blockAll == nil ? "unknown" : "observed", "Настройка block all в Application Firewall")

        let tcp = try? runCommand(URL(fileURLWithPath: "/usr/sbin/netstat"), ["-an", "-p", "tcp"], timeout: 4)
        let tcpOutput = String(decoding: tcp?.stdout ?? Data(), as: UTF8.self)
        let tcpAvailable = tcp?.status == 0 && tcpOutput.contains("Local Address")
        let listeners = tcpOutput.split(separator: "\n").compactMap { line -> (port: Int, label: String)? in
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count >= 6, ["tcp4", "tcp6", "tcp46"].contains(fields[0]), fields[5] == "LISTEN",
                  let separator = fields[3].lastIndex(of: "."), let port = UInt16(fields[3][fields[3].index(after: separator)...]) else { return nil }
            let address = String(fields[3][..<separator])
            if address == "*" { return (Int(port), "\(fields[0]) *:\(port)") }
            guard ["0.0.0.0", "::"].contains(address) || macHosts.contains(address) else { return nil }
            return (Int(port), "\(fields[0]) [\(address)]:\(port)")
        }
        let visibleListeners = Set(listeners.map(\.label)).sorted()
        let unexpected = Set(listeners.map(\.port)).subtracting(profile.allowedTCP).sorted()
        let list = profile.allowedTCP.isEmpty ? "пуст" : profile.allowedTCP.map(String.init).joined(separator: ", ")
        let tcpExpected = profile.enforceTCP ? "Сетевые TCP-привязки входят в разрешённый список. Список \(list)."
            : "Каждая сетевая привязка должна быть нужна. Локальным службам достаточно loopback."
        let tcpNeedsReview = profile.enforceTCP ? !unexpected.isEmpty : !visibleListeners.isEmpty
        let tcpStatus = tcpAvailable ? (tcpNeedsReview ? "attention" : "pass") : "unknown"
        var tcpActual = tcpAvailable ? "Привязок к сетевым адресам: \(visibleListeners.count)" : "Таблица TCP недоступна"
        if tcpAvailable && profile.enforceTCP {
            tcpActual += " · Вне списка: " + (unexpected.isEmpty ? "0" : unexpected.map(String.init).joined(separator: ", "))
        }
        check("mac_listeners", "TCP-службы на сетевых адресах Mac",
              tcpExpected, tcpActual, tcpStatus,
              "Таблица TCP LISTEN на Mac. Доступ с других устройств проверяется отдельно.")
        if tcpStatus == "attention" {
            let affected = profile.enforceTCP ? listeners.filter { unexpected.contains($0.port) }.map(\.label) : visibleListeners
            add("Этот Mac", "mac_listeners", profile.enforceTCP ? "TCP-привязки вне разрешённого списка" : "TCP-службы слушают сетевые интерфейсы",
                Set(affected).sorted().joined(separator: " · "),
                "Проверь, какие службы нужны другим устройствам. Фактический доступ также зависит от брандмауэра.")
        }
        let inScopeWeb = webDevices.filter { here($0.host) }
        let httpDevices = inScopeWeb.filter { $0.web == "http" }
        check("cleartext_http", "Сохранённое веб-управление",
              "Для сохранённых ссылок управления используется HTTPS.",
              "HTTP: \(httpDevices.count) · HTTPS: \(inScopeWeb.count - httpDevices.count)",
              inScopeWeb.isEmpty ? "unknown" : (httpDevices.isEmpty ? "pass" : "attention"), "Подключения NetSwarm в текущей сети")
        for device in httpDevices {
            add(device.name, "cleartext_http", "В NetSwarm сохранена HTTP-ссылка управления", device.host,
                "Проверь, поддерживает ли устройство HTTPS, и сохрани HTTPS-ссылку после настройки.")
        }
        let inScopeSNMP = snmpVersions.filter { here($0.key) }
        let legacySNMP = inScopeSNMP.keys.filter { inScopeSNMP[$0] == "2c" }.sorted()
        check("cleartext_snmp", "Опрос оборудования по SNMP",
              "Источники LLDP используют SNMPv3 с аутентификацией и шифрованием.",
              "SNMPv2c: \(legacySNMP.count) · SNMPv3: \(inScopeSNMP.count - legacySNMP.count)",
              inScopeSNMP.isEmpty ? "unknown" : (legacySNMP.isEmpty ? "pass" : "attention"), "Настройки опроса NetSwarm в текущей сети")
        for host in legacySNMP {
            add(host, "cleartext_snmp", "Опрос LLDP настроен на SNMPv2c", "Версия источника в NetSwarm · 2c",
                "Если оборудование поддерживает SNMPv3, настрой на нём аутентификацию и шифрование, затем обнови источник LLDP.")
        }
        var announced = Set<String>()
        for service in neighbors where service["source"] == "Bonjour" && service["type"] == "_http._tcp." {
            guard let name = service["name"], let host = service["host"], let port = service["port"].flatMap(UInt16.init), port > 0,
                  let addresses = service["addresses"], let address = addresses.split(separator: ",").map(String.init)
                    .first(where: { !macHosts.contains($0) && here($0) }), announced.insert(host + "|" + String(port)).inserted else { continue }
            add(name, "announced_http", "Устройство объявляет HTTP через Bonjour", "\(address) · TCP \(port)",
                "Проверь назначение службы. Если это панель управления, сверь наличие HTTPS в настройках устройства.")
        }
        check("announced_http", "HTTP-службы в объявлениях Bonjour",
              "Объявленные HTTP-службы проверены по назначению. Для панелей управления сверено использование HTTPS.",
              "Объявлений HTTP в снимке: \(announced.count)", announced.isEmpty ? "unknown" : "attention",
              "Объявления Bonjour. Настройки и ответы самих служб не проверены.")
        check("device_config", "Конфигурация роутера и других устройств",
              "Проверены версия прошивки, настройки управления и правила фильтрации устройства.",
              "Конфигурации устройств не получены", "unknown", "Для проверки нужны данные от самих устройств")

        return ["source": "lan", "name": "Безопасность Mac", "count": peers.count, "interfaces": interfaces,
                "firewall": firewallState, "tcpAvailable": tcpAvailable, "findings": findings,
                "criteriaVersion": 2, "checks": checks,
                "policyMac": ["enforceTCP": profile.enforceTCP, "allowedTCP": profile.allowedTCP,
                              "requireStealth": profile.requireStealth, "restrictDownloadedApps": profile.restrictDownloadedApps],
                "peers": peers.map { row in row.filter { ["host", "interface", "name", "source", "role", "reachability"].contains($0.key) } },
                "checkedAt": ISO8601DateFormatter().string(from: Date())]
    }

    private func monitorNetwork() {
        guard pathMonitor == nil else { return }
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] _ in
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                if firstNetworkPath {
                    firstNetworkPath = false
                    return
                }
                networkEpoch += 1
                keeneticWindow?.close()
                neighborAddresses.removeAll()
                stopLANSearch()
                lanSearchOffset = 0
                lldpSources.removeAll()
                if defenderReport?["source"] as? String == "lan" { defenderReport = nil }
                if discovery != nil { discovery = Discovery() }
                web.evaluateJavaScript("window.netSwarmNetworkChanged?.()", completionHandler: nil)
            }
        }
        pathMonitor = monitor
        monitor.start(queue: DispatchQueue(label: "ru.netswarm.network-path"))
    }

    private func searchLAN(id: String) throws {
        guard lanSearch == nil else { throw OperationError("Автопоиск уже запущен.") }
        let targets = searchTargets(from: localAddresses())
        guard !targets.isEmpty else { throw OperationError("Приватная локальная сеть IPv4 не найдена.") }
        let search = LANSearch()
        lanSearch = search
        let known = neighborAddresses
        probeQueue.async { [self] in
            let results = search.run(targets, known: known)
            DispatchQueue.main.async { [self] in
                guard lanSearch === search else {
                    reply(id, ["error": "Автопоиск остановлен."])
                    return
                }
                lanSearch = nil
                let responsive = results.filter { $0["outcome"] as? String == "reply" }.compactMap { $0["host"] as? String }
                neighborAddresses.formUnion(responsive)
                discovery?.resolveNames(for: responsive)
                reply(id, ["results": results, "checked": targets.count])
            }
        }
    }

    private func stopLANSearch() {
        lanSearch?.cancel()
        lanSearch = nil
    }

    private func searchTargets(from local: [[String: String]]) -> [LANProbeTarget] {
        let privateRanges: [ClosedRange<UInt64>] = [0x0A000000...0x0AFFFFFF, 0xAC100000...0xAC1FFFFF,
            0xC0A80000...0xC0A8FFFF, 0xA9FE0000...0xA9FEFFFF]
        func number(_ string: String?) -> UInt64? {
            string.flatMap(IPv4Address.init(_:)).map { $0.rawValue.reduce(0) { ($0 << 8) | UInt64($1) } }
        }
        let own = Set(local.compactMap { number($0["host"]) })
        var ranges: [(first: UInt64, size: UInt64, interface: String)] = []
        var seen = Set<String>()
        for entry in local {
            guard let host = number(entry["host"]), let mask = number(entry["mask"]),
                  let scope = privateRanges.first(where: { $0.contains(host) }), let interface = entry["interface"] else { continue }
            let network = host & mask
            let broadcast = network | (mask ^ 0xFFFFFFFF)
            guard broadcast > network + 1, seen.insert("\(network)/\(mask)@\(interface)").inserted else { continue }
            let first = max(network + 1, scope.lowerBound)
            let last = min(broadcast - 1, scope.upperBound)
            if first <= last { ranges.append((first, last - first + 1, interface)) }
        }
        let total = ranges.reduce(UInt64(0)) { $0 + $1.size }
        guard total > 0 else { return [] }
        let count = min(total, 254)
        let start = lanSearchOffset % total
        lanSearchOffset = (start + count) % total
        return (0..<count).compactMap { step in
            var offset = (start + step) % total
            for range in ranges {
                if offset < range.size {
                    let address = range.first + offset
                    if own.contains(address) { return nil }
                    let host = [24, 16, 8, 0].map { String((address >> $0) & 255) }.joined(separator: ".")
                    return LANProbeTarget(host: host, interface: range.interface)
                }
                offset -= range.size
            }
            return nil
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
                let action = arguments.first
                let start = action == "start"
                var command = ["shell", "--tty=false", "--workdir", "/tmp"]
                if start { command.append("--start") }
                command += ["netswarm", "sudo", "-n", "python3", "-"] + arguments
                let result = try runCommand(lab.executable, command, environment: environment,
                                            input: input, timeout: start ? 150 : action == "restore" ? 100 : 55)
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
                let args = ["-n", "-c", "1"] + (device.ipv6 ? [] : ["-W", "1500", "-t", "2"]) + [device.host]
                let result = try runCommand(command, args, timeout: device.ipv6 ? 15 : 5)
                switch result.status {
                case 0:
                    let output = String(decoding: result.stdout, as: UTF8.self)
                    let line = output.split(separator: "\n").first { $0.contains("time=") }
                    reply(id, ["ok": true, "outcome": "reply", "detail": line.map(String.init) ?? "Получен ответ"])
                case 2:
                    reply(id, ["ok": false, "outcome": "noReply", "detail": "Нет ответа на ping"])
                default:
                    reply(id, ["ok": false, "outcome": "error", "detail": "Не удалось выполнить ping."])
                }
            } catch {
                reply(id, ["ok": false, "outcome": "error", "detail": error.localizedDescription])
            }
        }
    }

    private func collectNeighbors(_ services: [[String: String]], local: [[String: String]]) -> [[String: String]] {
        let interfaces = Set(local.compactMap { $0["interface"] })
        var neighbors = local + services
        let arp = URL(fileURLWithPath: "/usr/sbin/arp")
        let extendedARP = try? runCommand(arp, ["-anl"], timeout: 3)
        let arpOutput = extendedARP?.status == 0 ? extendedARP?.stdout
            : (try? runCommand(arp, ["-an"], timeout: 3))?.stdout
        let ndp = try? runCommand(URL(fileURLWithPath: "/usr/sbin/ndp"), ["-an"], timeout: 3)
        let gateways = ["inet", "inet6"].flatMap { family -> [[String: String]] in
            let routes = try? runCommand(URL(fileURLWithPath: "/usr/sbin/netstat"), ["-rn", "-f", family], timeout: 3)
            return String(decoding: routes?.stdout ?? Data(), as: UTF8.self).split(separator: "\n").compactMap { line in
                let fields = line.split(whereSeparator: \.isWhitespace)
                guard fields.count >= 4, fields[0] == "default", interfaces.contains(String(fields[3])),
                      let address = fields[1].split(separator: "%").first,
                      IPv4Address(String(address)) != nil || IPv6Address(String(address)) != nil else { return nil }
                return ["host": String(fields[1]), "interface": String(fields[3]), "name": "Шлюз Mac",
                        "role": "gateway", "source": "Маршрутизация"]
            }
        }
        let gatewayKeys = Set(gateways.compactMap(neighborKey))
        var seen = Set<String>()
        for line in String(decoding: arpOutput ?? Data(), as: UTF8.self).split(separator: "\n") {
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count >= 5 else { continue }
            let legacy = fields[4] == "on" && fields.count >= 6 && fields[1].hasPrefix("(") && fields[1].hasSuffix(")")
            let host = legacy ? String(fields[1].dropFirst().dropLast()) : String(fields[0])
            let mac = String(fields[legacy ? 3 : 1])
            let interface = String(fields[legacy ? 5 : 4])
            guard let address = IPv4Address(host), !address.isMulticast,
                  interfaces.contains(interface), !mac.hasPrefix("("), mac != "ff:ff:ff:ff:ff:ff" else { continue }
            let key = host + "|" + interface
            let gateway = gatewayKeys.contains(key)
            guard gateway || local.contains(where: { $0["interface"] == interface && sameIPv4Subnet(address, $0) }) else { continue }
            let reachability = !legacy && (fields[2] == "expired" || fields[3] == "expired") ? "stale" : "cached"
            var entry = ["host": host, "interface": interface, "mac": mac, "source": "ARP", "reachability": reachability]
            if gateway {
                entry["name"] = "Шлюз Mac"
                entry["role"] = "gateway"
            }
            neighbors.append(entry)
            seen.insert(key)
        }
        let ndpOutput = String(decoding: ndp?.stdout ?? Data(), as: UTF8.self)
        for line in ndpOutput.split(separator: "\n").dropFirst() {
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count >= 5, !fields[1].hasPrefix("("), fields[1].contains(":"),
                  fields[3] != "permanent", fields[3] != "expired", interfaces.contains(String(fields[2])),
                  let endpoint = fields[0].split(separator: "%", maxSplits: 1).first else { continue }
            guard let address = IPv6Address(String(endpoint)), !address.isMulticast else { continue }
            let reachability = fields[4] == "R" ? "reachable" : "stale"
            var entry = ["host": String(fields[0]), "interface": String(fields[2]), "mac": String(fields[1]),
                         "source": "NDP", "reachability": reachability]
            let key = String(fields[0]) + "|" + String(fields[2])
            if gatewayKeys.contains(key) {
                entry["name"] = "Шлюз Mac"
                entry["role"] = "gateway"
            }
            neighbors.append(entry)
            seen.insert(key)
        }
        for gateway in gateways {
            if let key = neighborKey(gateway), seen.insert(key).inserted { neighbors.append(gateway) }
        }
        return neighbors.map { entry in
            var row = entry
            guard let address = row.removeValue(forKey: "mac"),
                  let identity = MACRegistry.identify(address, using: MACRegistry.assignments) else { return row }
            return row.merging(identity) { _, normalized in normalized }
        }
    }

    private func readNeighbors(_ services: [[String: String]], epoch: Int, id: String) {
        probeQueue.async { [self] in
            let local = localAddresses()
            let snapshot = collectNeighbors(services, local: local)
            DispatchQueue.main.async { [self] in
                guard epoch == networkEpoch else { return }
                let own = Set(local.compactMap { $0["host"] })
                let observed = snapshot.filter { $0["reachability"] != nil }.compactMap { $0["host"] }.filter { !own.contains($0) }
                neighborAddresses.formUnion(observed)
                discovery?.resolveNames(for: observed)
                reply(id, ["neighbors": snapshot, "dnsNames": discovery?.names ?? [:]])
            }
        }
    }

    private func neighborKey(_ row: [String: String]) -> String? {
        guard let host = row["host"], let interface = row["interface"] else { return nil }
        return host + "|" + interface
    }

    private func sameIPv4Subnet(_ address: IPv4Address, _ local: [String: String]) -> Bool {
        guard let host = local["host"].flatMap(IPv4Address.init(_:)),
              let mask = local["mask"].flatMap(IPv4Address.init(_:)) else { return false }
        return zip(zip(address.rawValue, host.rawValue), mask.rawValue).allSatisfy { pair, bits in
            pair.0 & bits == pair.1 & bits
        }
    }

    private func numericHost(_ address: UnsafePointer<sockaddr>) -> String? {
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        guard getnameinfo(address, socklen_t(address.pointee.sa_len), &host, socklen_t(host.count),
                          nil, 0, NI_NUMERICHOST) == 0 else { return nil }
        return String(cString: host)
    }

    private func localAddresses() -> [[String: String]] {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0, let first else { return [] }
        defer { freeifaddrs(first) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        var results: [[String: String]] = []
        while let item = cursor?.pointee {
            cursor = item.ifa_next
            guard let address = item.ifa_addr, [UInt8(AF_INET), UInt8(AF_INET6)].contains(address.pointee.sa_family),
                  item.ifa_flags & UInt32(IFF_UP) != 0, item.ifa_flags & UInt32(IFF_RUNNING) != 0,
                  let rawName = item.ifa_name else { continue }
            let interface = String(cString: rawName)
            guard ["en", "bridge", "bond"].contains(where: interface.hasPrefix), let host = numericHost(address) else { continue }
            var entry = ["host": host, "interface": interface, "name": "Этот Mac", "role": "local", "source": "Mac"]
            if address.pointee.sa_family == UInt8(AF_INET), let mask = item.ifa_netmask {
                entry["mask"] = numericHost(mask)
            }
            results.append(entry)
        }
        return results.sorted { ($0["mask"] == nil ? 1 : 0) < ($1["mask"] == nil ? 1 : 0) }
    }

    private func field(_ key: String, in data: [String: Any]) -> String {
        (data[key] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func encodedDevices(_ entries: [Device]) throws -> Any {
        try JSONSerialization.jsonObject(with: JSONEncoder().encode(entries))
    }

    private func saveDevices(_ entries: [Device], id: String, added: UUID? = nil) throws {
        let encoded = try JSONEncoder().encode(entries)
        let json = try JSONSerialization.jsonObject(with: encoded)
        UserDefaults.standard.set(encoded, forKey: deviceKey)
        devices = entries
        var result = ["devices": json]
        result["addedDevice"] = added?.uuidString
        reply(id, result)
    }

    private func openSSH(_ device: Device, id: String) throws {
        guard !device.user.isEmpty else { throw OperationError("Укажи SSH-логин.") }
        try openTerminal(URL(fileURLWithPath: "/usr/bin/ssh"), arguments: [
            "-o", "StrictHostKeyChecking=ask", "-o", "ConnectTimeout=8",
            "-p", String(device.port), "-l", device.user, "--", device.host
        ], id: id)
    }

    private func openBrowser(_ url: URL, id: String) throws {
        guard NSWorkspace.shared.open(url) else { throw OperationError("Не удалось открыть адрес в браузере.") }
        reply(id, ["ok": true])
    }

    private func keeneticCable(_ address: IPv4Address, host: String) throws -> (interface: String, localIP: String) {
        let ethernet = Set((SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] ?? []).compactMap { adapter -> String? in
            guard SCNetworkInterfaceGetInterfaceType(adapter) as String? == kSCNetworkInterfaceTypeEthernet as String else { return nil }
            return SCNetworkInterfaceGetBSDName(adapter) as String?
        })
        guard !ethernet.isEmpty else { throw OperationError("Mac не обнаружил Ethernet-адаптер. Проверь подключение адаптера к Mac.") }
        let links = ethernet.reduce(into: [String: Bool]()) { states, interface in
            let key = "State:/Network/Interface/\(interface)/Link" as CFString
            let link = SCDynamicStoreCopyValue(nil, key) as? [String: Any]
            states[interface] = link?[kSCPropNetLinkActive as String] as? Bool
        }
        let local = localAddresses()
        guard !local.contains(where: { $0["host"] == host }) else {
            throw OperationError("\(host) — адрес этого Mac. Укажи IPv4 самого Keenetic.")
        }
        let ethernetIPv4 = local.filter { row in
            guard let interface = row["interface"] else { return false }
            return ethernet.contains(interface) && links[interface] != false && row["mask"] != nil
        }
        if ethernetIPv4.isEmpty {
            if !links.isEmpty && links.values.allSatisfy({ !$0 }) {
                let adapters = links.keys.sorted().joined(separator: ", ")
                throw OperationError("Mac видит Ethernet-адаптеры (\(adapters)). macOS не сообщает об активном линке. Проверь кабель и индикатор LAN на Keenetic.")
            }
            throw OperationError("На Ethernet пока нет IPv4-адреса. Проверь, получил ли Mac адрес от DHCP маршрутизатора или задан ли ручной IPv4.")
        }
        let wired = ethernetIPv4.filter { sameIPv4Subnet(address, $0) }
        guard !wired.isEmpty else {
            let addresses = ethernetIPv4.compactMap { $0["host"] }.joined(separator: ", ")
            throw OperationError("Ethernet Mac использует IPv4 \(addresses). Адрес \(host) находится вне кабельной подсети. Проверь IPv4 Keenetic.")
        }
        let route = try runCommand(URL(fileURLWithPath: "/sbin/route"), ["-n", "get", host], timeout: 3)
        let fields = String(decoding: route.stdout, as: UTF8.self).split(separator: "\n")
            .map { $0.trimmingCharacters(in: .whitespaces) }
        let interface = fields.first(where: { $0.hasPrefix("interface:") })?.split(whereSeparator: \.isWhitespace).last.map(String.init)
        let viaGateway = fields.contains { $0.hasPrefix("flags:") && $0.contains("GATEWAY") }
        guard route.status == 0, !viaGateway, let interface,
              let localIP = wired.first(where: { $0["interface"] == interface })?["host"] else {
            let path = interface.map { "macOS выбрала интерфейс \($0)." } ?? "macOS не определила интерфейс маршрута."
            throw OperationError("Для \(host) нужен прямой маршрут по Ethernet. \(path) Проверь, совпадают ли подсети Keenetic и другой подключённой сети.")
        }
        return (interface, localIP)
    }

    private func openKeeneticSetup(_ input: String, id: String) throws {
        guard let address = IPv4Address(input), !address.isMulticast else {
            throw OperationError("Укажи IPv4 маршрутизатора, например 192.168.1.1.")
        }
        let host = address.rawValue.map(String.init).joined(separator: ".")
        guard let url = URL(string: "http://" + host + "/") else {
            throw OperationError("Не удалось составить адрес мастера Keenetic.")
        }
        keeneticRequest = id
        let epoch = networkEpoch
        probeQueue.async { [self] in
            let checked = Result {
                let cable = try keeneticCable(address, host: host)
                let response = try runCommand(URL(fileURLWithPath: "/usr/bin/curl"), [
                    "--disable", "--silent", "--include", "--noproxy", "*", "--interface", cable.interface,
                    "--connect-timeout", "2", "--max-time", "4", "--max-filesize", "262144", "--limit-rate", "128K",
                    "--", url.absoluteString
                ], timeout: 5)
                let page = String(decoding: response.stdout.prefix(262144), as: UTF8.self)
                guard [0, 63].contains(response.status), page.hasPrefix("HTTP/") else {
                    throw OperationError("Маршрут к \(host) проходит через Ethernet \(cable.interface) (Mac \(cable.localIP)). Веб-панель не ответила по HTTP. Проверь адрес Keenetic и доступность веб-панели на его LAN-порту.")
                }
                guard let identity = KeeneticIdentity.read(page) else {
                    throw OperationError("Веб-панель \(host) ответила. По ответу не удалось подтвердить Keenetic. Встроенная настройка сейчас поддерживает Keenetic.")
                }
                return (cable, identity)
            }
            DispatchQueue.main.async { [self] in
                guard keeneticRequest == id else {
                    reply(id, ["error": "Проверка Keenetic отменена."])
                    return
                }
                keeneticRequest = nil
                guard epoch == networkEpoch else {
                    reply(id, ["error": "Сеть Mac изменилась. Запусти проверку Keenetic ещё раз."])
                    return
                }
                do {
                    let (cable, identity) = try checked.get()
                    keeneticWindow?.close()
                    let panel = KeeneticSetupWindow(address: url, identity: identity, interface: cable.interface, localIP: cable.localIP) { [weak self] in
                        self?.keeneticWindow = nil
                    }
                    keeneticWindow = panel
                    panel.showWindow(nil)
                    reply(id, ["ok": true])
                } catch {
                    reply(id, ["error": error.localizedDescription])
                }
            }
        }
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
