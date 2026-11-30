import SwiftUI
import UIKit
import CoreLocation
import Network

/// Real readings from this phone, shown on Home. Nothing here is attached to protocol objects: location is display only.
final class DeviceTelemetry: NSObject, ObservableObject, CLLocationManagerDelegate {
    @Published var modelIdentifier = ""
    @Published var deviceName = ""
    @Published var systemVersion = ""
    @Published var batteryLevel: Float = -1
    @Published var batteryState: UIDevice.BatteryState = .unknown
    @Published var lowPower = false
    @Published var thermal = "nominal"
    @Published var connectivity = "checking"
    @Published var location: CLLocation?
    @Published var locationAuth: CLAuthorizationStatus = .notDetermined
    @Published var heading: CLHeading?
    @Published var place: String?

    private let lm = CLLocationManager()
    private let monitor = NWPathMonitor()
    private let geocoder = CLGeocoder()
    private var lastGeocode: Date = .distantPast

    override init() {
        super.init()
        let d = UIDevice.current
        d.isBatteryMonitoringEnabled = true
        var sys = utsname(); uname(&sys)
        modelIdentifier = withUnsafePointer(to: &sys.machine) { $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) } }
        deviceName = d.model; systemVersion = "\(d.systemName) \(d.systemVersion)"
        readPower()
        NotificationCenter.default.addObserver(self, selector: #selector(readPower), name: UIDevice.batteryLevelDidChangeNotification, object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(readPower), name: UIDevice.batteryStateDidChangeNotification, object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(readPower), name: .NSProcessInfoPowerStateDidChange, object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(readPower), name: ProcessInfo.thermalStateDidChangeNotification, object: nil)
        monitor.pathUpdateHandler = { [weak self] p in
            let kinds: [(NWInterface.InterfaceType, String)] = [(.wifi, "Wi-Fi"), (.cellular, "Cellular"), (.wiredEthernet, "Ethernet")]
            let names = kinds.filter { p.usesInterfaceType($0.0) }.map { $0.1 }
            let text = p.status == .satisfied ? (names.isEmpty ? "Online" : names.joined(separator: " + ")) : "Offline"
            DispatchQueue.main.async { self?.connectivity = text }
        }
        monitor.start(queue: DispatchQueue(label: "relay.telemetry.net"))
        lm.delegate = self; lm.desiredAccuracy = kCLLocationAccuracyBest; lm.distanceFilter = 5
        locationAuth = lm.authorizationStatus
        if locationAuth == .authorizedWhenInUse || locationAuth == .authorizedAlways { startLocation() }
    }

    @objc private func readPower() {
        DispatchQueue.main.async {
            let d = UIDevice.current
            self.batteryLevel = d.batteryLevel; self.batteryState = d.batteryState
            self.lowPower = ProcessInfo.processInfo.isLowPowerModeEnabled
            switch ProcessInfo.processInfo.thermalState { case .nominal: self.thermal = "Normal"; case .fair: self.thermal = "Warm"; case .serious: self.thermal = "Hot"; case .critical: self.thermal = "Critical"; @unknown default: self.thermal = "Unknown" }
        }
    }

    func enableLocation() {
        if lm.authorizationStatus == .notDetermined { lm.requestWhenInUseAuthorization() } else { startLocation() }
    }
    private func startLocation() {
        lm.startUpdatingLocation()
        if CLLocationManager.headingAvailable() { lm.startUpdatingHeading() }
    }

    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        locationAuth = manager.authorizationStatus
        if locationAuth == .authorizedWhenInUse || locationAuth == .authorizedAlways { startLocation() }
    }
    func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard let l = locations.last else { return }
        location = l
        if Date().timeIntervalSince(lastGeocode) > 60 && !geocoder.isGeocoding {   // reverse geocoding needs Internet; purely cosmetic
            lastGeocode = Date()
            geocoder.reverseGeocodeLocation(l) { [weak self] marks, _ in
                guard let m = marks?.first else { return }
                let parts = [m.name, m.locality].compactMap { $0 }
                DispatchQueue.main.async { self?.place = parts.isEmpty ? nil : parts.joined(separator: ", ") }
            }
        }
    }
    func locationManager(_ manager: CLLocationManager, didUpdateHeading newHeading: CLHeading) { heading = newHeading }
    func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {}

    var batteryText: String {
        guard batteryLevel >= 0 else { return "unknown" }
        let pct = Int((batteryLevel * 100).rounded())
        switch batteryState { case .charging: return "\(pct)% charging"; case .full: return "\(pct)% full"; default: return "\(pct)%" }
    }
    var locationAuthText: String {
        switch locationAuth {
        case .notDetermined: return "Not requested"
        case .denied: return "Denied in Settings"
        case .restricted: return "Restricted"
        default: return "Allowed while using the app"
        }
    }
}
