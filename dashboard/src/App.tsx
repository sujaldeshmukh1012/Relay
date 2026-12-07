import { useMemo, useState } from "react";
import { activity, incidents as exerciseIncidents } from "./demoData";
import { deliveryLabels, type Incident } from "./domain/operations";

const tabs = ["Overview", "Incidents", "Network", "Communications", "Devices", "Verification", "Administration"];

function IncidentCard({ incident, selected, onSelect }: { incident: Incident; selected: boolean; onSelect: () => void }) {
  return (
    <button className={`incident ${selected ? "selected" : ""}`} onClick={onSelect}>
      <span className={`severity ${incident.severity}`} aria-label={`${incident.severity} severity`} />
      <span>
        <strong>{incident.id}</strong>
        <small>{incident.title}</small>
      </span>
      <span className="incident-state">{deliveryLabels[incident.delivery]}</span>
    </button>
  );
}

export default function App() {
  const [tab, setTab] = useState("Overview");
  const [selectedID, setSelectedID] = useState(exerciseIncidents[0].id);
  const selected = useMemo(() => exerciseIncidents.find((item) => item.id === selectedID)!, [selectedID]);

  return (
    <main>
      <header className="command-header">
        <div><p className="eyebrow">RELAY / COMMAND</p><h1>Emergency Operations Center</h1></div>
        <div className="system-state"><span className="pulse" /> EXERCISE MODE <small>Illustrative data · no live connection</small></div>
      </header>

      <nav aria-label="Command modules">
        {tabs.map((item) => <button key={item} className={tab === item ? "active" : ""} onClick={() => setTab(item)}>{item}</button>)}
      </nav>

      <section className="status-grid" aria-label="Operational summary">
        <article><small>Active SOS</small><strong className="red">1</strong><span>1 delivered · 0 acknowledged</span></article>
        <article><small>Known devices</small><strong>24</strong><span>7 stale · 3 nearby</span></article>
        <article><small>Shelters ready</small><strong className="green">3</strong><span>Last verified 8 min ago</span></article>
        <article><small>Pending updates</small><strong className="amber">4</strong><span>2 stored by relays</span></article>
      </section>

      <div className="workspace">
        <aside className="incident-rail">
          <div className="panel-title"><h2>Incident queue</h2><span>{exerciseIncidents.length} open</span></div>
          {exerciseIncidents.map((incident) => <IncidentCard key={incident.id} incident={incident} selected={selected.id === incident.id} onSelect={() => setSelectedID(incident.id)} />)}
        </aside>

        <section className="map-panel">
          <div className="panel-title"><h2>Operational map</h2><span>Exercise area · map tiles offline</span></div>
          <div className="map-canvas" role="img" aria-label="Schematic exercise map with incident and responder markers">
            <div className="zone zone-a">ZONE A</div><div className="zone zone-b">ZONE B</div>
            <div className="road horizontal one" /><div className="road horizontal two" /><div className="road vertical one" /><div className="road vertical two" />
            <button className="marker sos" style={{ left: "34%", top: "37%" }} aria-label="Selected medical SOS" />
            <button className="marker responder" style={{ left: "67%", top: "29%" }} aria-label="Responder location" />
            <button className="marker shelter" style={{ left: "22%", top: "70%" }} aria-label="Ready shelter" />
            <svg className="route" viewBox="0 0 100 100" preserveAspectRatio="none"><path d="M34 37 L52 58 L67 29" /></svg>
          </div>
          <article className="selection">
            <div><p className="eyebrow">SELECTED INCIDENT · VERIFIED SIGNATURE</p><h2>{selected.id} · {selected.title}</h2><p>{selected.summary}</p></div>
            <dl><div><dt>Delivery</dt><dd>{deliveryLabels[selected.delivery]}</dd></div><div><dt>Responder</dt><dd>{selected.assignedResponder ?? "Unassigned"}</dd></div><div><dt>Location</dt><dd>{selected.location ? `±${selected.location.accuracyMeters} m · reported, not live` : "Not shared"}</dd></div></dl>
            <button className="primary" disabled={selected.verification !== "verified"}>Assign responder</button>
          </article>
        </section>

        <aside className="activity-panel">
          <div className="panel-title"><h2>Live activity</h2><span>Verified records</span></div>
          {activity.map((event) => <article className="event" key={event.id}><span className={`event-dot ${event.tone}`} /><div><strong>{event.title}</strong><p>{event.detail}</p></div><time>{event.at}</time></article>)}
        </aside>
      </div>

      <footer><span>RELAY Core verification adapter: not connected</span><span>Station: see ../station</span><span>Local cache: exercise fixtures</span></footer>
    </main>
  );
}
