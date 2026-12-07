import SwiftUI
import MapKit
import StationCore

struct MapPane: View {
    @EnvironmentObject var model: StationModel
    @State private var camera: MapCameraPosition = .automatic
    @State private var fittedOnce = false
    @State private var style = 0
    @State private var showAccuracy = true
    @State private var showNodes = true
    @State private var showHelp = true

    private var points: [MapPoint] { model.snapshot.points.filter { ($0.kind == .node && showNodes) || ($0.kind == .helpRequest && showHelp) } }
    private var mapSelection: Binding<String?> {
        Binding(get: {
            switch model.selection {
            case .node(let id)?: return "n-" + id
            case .record(let seq)?: return model.snapshot.records.first { $0.seq == seq }.map { "h-" + $0.objectID.hexString }
            default: return nil
            }
        }, set: { id in
            guard let id else { return }
            if id.hasPrefix("n-") { model.selection = .node(String(id.dropFirst(2))) }
            else if let r = model.snapshot.records.first(where: { "h-" + $0.objectID.hexString == id }) { model.selection = .record(r.seq) }
        })
    }

    var body: some View {
        ZStack(alignment: .topLeading) {
            Map(position: $camera, selection: mapSelection) {
                ForEach(points) { p in
                    let c = CLLocationCoordinate2D(latitude: p.lat, longitude: p.lon)
                    if showAccuracy, let a = p.acc, a > 0 {
                        MapCircle(center: c, radius: a).foregroundStyle((p.kind == .node ? Style.node : Style.incident).opacity(0.10)).stroke((p.kind == .node ? Style.node : Style.incident).opacity(0.6), lineWidth: 1)
                    }
                    Annotation(p.label, coordinate: c, anchor: .center) {
                        if p.kind == .node { Circle().fill(Style.node).frame(width: 11, height: 11).overlay(Circle().stroke(.white, lineWidth: 1.5)) }
                        else { Rectangle().fill(Style.incident).frame(width: 10, height: 10).rotationEffect(.degrees(45)).overlay(Rectangle().stroke(.white, lineWidth: 1.5).rotationEffect(.degrees(45))) }
                    }.tag(p.id)
                }
            }
            .mapStyle(style == 0 ? .standard(elevation: .flat) : .hybrid)
            .onChange(of: model.snapshot.points.count) { _, n in if n > 0 && !fittedOnce { fit() } }

            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 10) {
                    Picker("", selection: $style) { Text("Map").tag(0); Text("Imagery").tag(1) }.pickerStyle(.segmented).labelsHidden().frame(width: 140)
                    Toggle("Nodes", isOn: $showNodes); Toggle("Messages", isOn: $showHelp); Toggle("Accuracy", isOn: $showAccuracy)
                    Button("Fit") { fit() }
                }.toggleStyle(.checkbox).controlSize(.small)
                legend
            }.padding(8).background(.regularMaterial, in: RoundedRectangle(cornerRadius: 4)).padding(8)

            VStack { Spacer(); HStack { footnote; Spacer() } }.padding(8)
        }
    }

    private var legend: some View {
        let nodes = model.snapshot.nodes
        return VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 6) { Circle().fill(Style.node).frame(width: 8, height: 8); Text("node: latest authenticated telemetry fix").font(Style.monoSmall) }
            HStack(spacing: 6) { Rectangle().fill(Style.incident).frame(width: 7, height: 7).rotationEffect(.degrees(45)); Text("signed message or help request that carries coordinates").font(Style.monoSmall) }
            Text("\(nodes.filter { $0.lat != nil }.count) of \(nodes.count) nodes have a position").font(Style.monoSmall).foregroundStyle(.secondary)
        }
    }

    private var footnote: some View {
        Text("Positions are only what devices reported. Nodes without a fix are not drawn. Map tiles need Internet; coordinates stay in the tables.")
            .font(Style.monoSmall).foregroundStyle(.secondary).padding(4).background(.regularMaterial, in: RoundedRectangle(cornerRadius: 3))
    }

    private func fit() {
        let pts = model.snapshot.points
        guard !pts.isEmpty else { return }
        fittedOnce = true
        var rect = MKMapRect.null
        for p in pts { let m = MKMapPoint(CLLocationCoordinate2D(latitude: p.lat, longitude: p.lon)); rect = rect.union(MKMapRect(x: m.x, y: m.y, width: 0, height: 0)) }
        let pad = max(rect.width, rect.height) * 0.3 + 2000
        camera = .rect(rect.insetBy(dx: -pad, dy: -pad))
    }
}
