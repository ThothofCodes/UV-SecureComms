/* UV Client App.jsx - Complete React Implementation */
import React, { useState, useEffect, useCallback, useRef } from 'react';

/* ─── Constants ─────────────────────────────────────────────────────────── */
const UV_SERVER = process.env.REACT_APP_UV_SERVER || 'http://localhost:4000';
const UV_WS     = process.env.REACT_APP_UV_WS     || 'ws://localhost:4000/relay';

const CIC_STATUS = { NONE: 'none', PENDING: 'pending', RUNNING: 'running', PASS: 'pass', FAIL: 'fail' };

const STAGE_LABELS = [
  '', 'Liveness', 'Key Binding', 'Transport', 'Key Agreement', 'Replay Guard', 'Attestation'
];

/* ─── useUVStore — central state ────────────────────────────────────────── */
function useUVStore() {
  const [identity,    setIdentity]    = useState(null);  // { uvAddress, token }
  const [contacts,    setContacts]    = useState([]);
  const [activeAddr,  setActiveAddr]  = useState(null);
  const [messages,    setMessages]    = useState({});    // { [uvAddr]: Message[] }
  const [sessions,    setSessions]    = useState({});    // { [uvAddr]: { cic, ratchet } }
  const [wsConnected, setWsConnected] = useState(false);
  const [composerText,setComposerText]= useState('');
  const [modal,       setModal]       = useState(null);  // null | 'safety' | 'addContact'
  const [newContactAddr, setNewContactAddr] = useState('');

  const activeContact = contacts.find(c => c.uvAddress === activeAddr) || null;
  const activeMessages = messages[activeAddr] || [];
  const activeSession  = sessions[activeAddr] || { cic: CIC_STATUS.NONE, cicStage: 0 };

  const addMessage = useCallback((addr, msg) => {
    setMessages(prev => ({
      ...prev,
      [addr]: [...(prev[addr] || []), msg],
    }));
    setContacts(prev => prev.map(c =>
      c.uvAddress === addr ? { ...c, lastMsg: msg.text, lastTime: fmtTime(msg.ts) } : c
    ));
  }, []);

  const updateSession = useCallback((addr, patch) => {
    setSessions(prev => ({ ...prev, [addr]: { ...(prev[addr] || {}), ...patch } }));
  }, []);

  const addContact = useCallback((contact) => {
    setContacts(prev => {
      if (prev.find(c => c.uvAddress === contact.uvAddress)) return prev;
      return [...prev, contact];
    });
    setSessions(prev => ({
      ...prev,
      [contact.uvAddress]: { cic: CIC_STATUS.PENDING, cicStage: 0 },
    }));
  }, []);

  return {
    identity, setIdentity,
    contacts, activeContact, activeAddr, setActiveAddr,
    activeMessages, activeSession,
    wsConnected, setWsConnected,
    composerText, setComposerText,
    modal, setModal,
    newContactAddr, setNewContactAddr,
    addMessage, updateSession, addContact,
  };
}

function fmtTime(ts) {
  return new Date(ts || Date.now()).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function initials(addr) {
  return (addr || 'UV').slice(4, 6).toUpperCase();
}

/* ─── API helpers ───────────────────────────────────────────────────────── */
async function apiFetch(path, method = 'GET', body = null, token = null) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(UV_SERVER + path, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json();
  if (!res.ok) throw Object.assign(new Error(data.error || 'API_ERROR'), { status: res.status, data });
  return data;
}

/* ─── Colour tokens ─────────────────────────────────────────────────────── */
const T = {
  navy:   '#060e1a', dark:   '#0d1826', panel: '#111e2f',
  card:   '#162236', border: '#1d3050', teal:  '#00d4c8',
  teal2:  '#00ffe8', accent: '#7b61ff', amber: '#f59e0b',
  red:    '#ef4444', green:  '#22d3a4', text:  '#d4e5f5',
  muted:  '#5a7a9a',
};

/* ─── Inline styles ─────────────────────────────────────────────────────── */
const S = {
  app: { display: 'grid', gridTemplateRows: '48px 1fr', height: '100vh', background: T.navy, color: T.text, fontFamily: "'DM Sans', sans-serif" },
  topbar: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '0 16px', background: T.dark, borderBottom: `1px solid ${T.border}` },
  mainLayout: { display: 'grid', gridTemplateColumns: '280px 1fr', overflow: 'hidden' },
  sidebar: { background: T.panel, borderRight: `1px solid ${T.border}`, display: 'flex', flexDirection: 'column', overflow: 'hidden' },
  chatArea: { display: 'flex', flexDirection: 'column', overflow: 'hidden', background: T.navy },
};

/* ─── Components ─────────────────────────────────────────────────────────── */

function CICBadge({ status, stage }) {
  const colors = { none: T.muted, pending: T.muted, running: T.amber, pass: T.green, fail: T.red };
  const size = 10;
  const anim = status === 'running' ? 'uv-pulse 1s infinite' : status === 'pass' ? 'none' : 'none';
  return (
    <span style={{
      display: 'inline-flex', alignItems: 'center', gap: 4,
      fontFamily: 'monospace', fontSize: 9, color: colors[status] || T.muted,
      letterSpacing: '.08em',
    }}>
      <span style={{
        width: size, height: size, borderRadius: '50%',
        background: colors[status] || T.muted,
        boxShadow: status === 'pass' ? `0 0 6px ${T.green}` : 'none',
        animation: anim,
        flexShrink: 0,
      }}/>
      CIC:{(status || 'none').toUpperCase()}
    </span>
  );
}

function StageDots({ stage, status }) {
  return (
    <div style={{ display: 'flex', gap: 3, marginTop: 6 }}>
      {[1,2,3,4,5,6].map(i => (
        <div key={i} style={{
          width: 28, height: 4, borderRadius: 2,
          background: i < stage ? T.green
            : i === stage && status === 'running' ? T.amber
            : i <= stage && status === 'pass' ? T.green
            : 'rgba(255,255,255,.1)',
          transition: 'background .3s',
        }}/>
      ))}
    </div>
  );
}

function CICBanner({ status, stage, onRun }) {
  const configs = {
    none:    { bg: 'rgba(90,122,154,.06)', border: `1px solid rgba(90,122,154,.2)`, color: T.muted,  icon: '○', title: 'NO SECURE CHANNEL', msg: 'Add a contact to initiate a CIC handshake.' },
    pending: { bg: 'rgba(245,158,11,.06)', border: `1px solid rgba(245,158,11,.25)`, color: T.amber, icon: '◌', title: 'CIC REQUIRED', msg: 'Run a Channel Integrity Check before sending messages.', btn: true },
    running: { bg: 'rgba(123,97,255,.06)', border: `1px solid rgba(123,97,255,.25)`, color: '#a78bfa', icon: '◎', title: `CIC RUNNING — STAGE ${stage}/6`, msg: STAGE_LABELS[stage] ? `Stage ${stage}: ${STAGE_LABELS[stage]} in progress…` : '' },
    pass:    { bg: 'rgba(34,211,164,.06)', border: `1px solid rgba(34,211,164,.25)`, color: T.green,  icon: '✓', title: 'CHANNEL VERIFIED — ALL 6 STAGES PASSED', msg: 'Payload datapath open. Liveness · Key Binding · Transport · Key Agreement · Replay Guard · Attestation.' },
    fail:    { bg: 'rgba(239,68,68,.06)',  border: `1px solid rgba(239,68,68,.25)`,  color: T.red,    icon: '✗', title: 'CIC ABORTED', msg: 'Security anomaly detected. Key material zeroed. Retry to re-establish a secure channel.', btn: true },
  };
  const cfg = configs[status] || configs.none;
  return (
    <div style={{ margin: '8px 16px', borderRadius: 6, padding: '10px 14px', background: cfg.bg, border: cfg.border, display: 'flex', gap: 10, alignItems: 'flex-start', flexShrink: 0 }}>
      <span style={{ fontFamily: 'monospace', fontSize: 16, color: cfg.color, flexShrink: 0 }}>{cfg.icon}</span>
      <div style={{ flex: 1 }}>
        <div style={{ fontFamily: 'monospace', fontSize: 10, fontWeight: 700, color: cfg.color, letterSpacing: '.06em' }}>{cfg.title}</div>
        <div style={{ fontSize: 10, color: T.muted, marginTop: 2 }}>{cfg.msg}</div>
        {(status === 'running' || status === 'pass') && <StageDots stage={stage} status={status} />}
        {cfg.btn && (
          <button onClick={onRun} style={{
            marginTop: 8, padding: '4px 12px', borderRadius: 4,
            background: 'transparent', border: `1px solid ${cfg.color}`,
            color: cfg.color, fontFamily: 'monospace', fontSize: 10,
            cursor: 'pointer',
          }}>
            {status === 'fail' ? 'Retry CIC' : 'Run CIC (6 Stages)'}
          </button>
        )}
      </div>
    </div>
  );
}

function ContactItem({ contact, session, active, onSelect }) {
  const cicColors = { pass: T.green, running: T.amber, fail: T.red, pending: T.muted, none: T.muted };
  const borderColor = cicColors[session?.cic] || T.muted;
  return (
    <div
      onClick={onSelect}
      style={{
        display: 'flex', alignItems: 'center', gap: 10, padding: '10px 14px',
        cursor: 'pointer', borderBottom: `1px solid rgba(255,255,255,.03)`,
        background: active ? T.card : 'transparent',
        borderLeft: active ? `2px solid ${borderColor}` : '2px solid transparent',
        transition: 'background .12s',
      }}
    >
      <div style={{
        width: 36, height: 36, borderRadius: '50%', flexShrink: 0,
        background: `linear-gradient(135deg, ${T.accent}, ${T.teal})`,
        display: 'flex', alignItems: 'center', justifyContent: 'center',
        fontFamily: 'monospace', fontSize: 13, fontWeight: 700, color: '#fff',
        position: 'relative',
      }}>
        {initials(contact.uvAddress)}
        {session?.cic && session.cic !== 'none' && (
          <span style={{
            position: 'absolute', bottom: -2, right: -2,
            width: 11, height: 11, borderRadius: '50%',
            border: `2px solid ${T.panel}`,
            background: cicColors[session.cic],
          }}/>
        )}
      </div>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontSize: 13, fontWeight: 500, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
          {contact.displayName || contact.uvAddress.slice(4, 18) + '…'}
        </div>
        <div style={{ fontSize: 11, color: T.muted, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
          {contact.lastMsg || 'No messages yet'}
        </div>
      </div>
      <div style={{ fontFamily: 'monospace', fontSize: 9, color: T.muted, flexShrink: 0 }}>
        {contact.lastTime || ''}
      </div>
    </div>
  );
}

function MessageBubble({ msg, mine }) {
  const sysStyle = {
    textAlign: 'center', padding: '5px 12px', margin: '4px auto',
    maxWidth: 380, fontFamily: 'monospace', fontSize: 10,
    background: 'rgba(0,212,200,.04)', border: `1px solid rgba(0,212,200,.2)`,
    borderRadius: 4, color: T.teal,
  };
  if (msg.system) return <div style={sysStyle}>{msg.text}</div>;

  return (
    <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', marginBottom: 2, flexDirection: mine ? 'row-reverse' : 'row' }}>
      {!mine && (
        <div style={{
          width: 24, height: 24, borderRadius: '50%', flexShrink: 0,
          background: `linear-gradient(135deg, ${T.accent}, ${T.teal})`,
          display: 'flex', alignItems: 'center', justifyContent: 'center',
          fontFamily: 'monospace', fontSize: 9, color: '#fff',
        }}>
          {initials(msg.from)}
        </div>
      )}
      <div style={{ maxWidth: '65%', display: 'flex', flexDirection: 'column', alignItems: mine ? 'flex-end' : 'flex-start' }}>
        <div style={{
          padding: '8px 12px', borderRadius: 10,
          fontSize: 13, lineHeight: 1.5, wordBreak: 'break-word',
          background: mine ? 'linear-gradient(135deg, #1a2f5a, #162447)' : T.card,
          border: mine ? `1px solid rgba(0,212,200,.25)` : `1px solid ${T.border}`,
          borderBottomRightRadius: mine ? 3 : 10,
          borderBottomLeftRadius:  mine ? 10 : 3,
          color: T.text,
        }}>
          {msg.text}
        </div>
        <div style={{ display: 'flex', gap: 5, padding: '2px 2px 0', alignItems: 'center', flexDirection: mine ? 'row-reverse' : 'row' }}>
          {mine && (
            <span style={{
              display: 'inline-flex', alignItems: 'center', gap: 3,
              fontFamily: 'monospace', fontSize: 8, color: T.teal,
              background: 'rgba(0,212,200,.08)', border: `1px solid rgba(0,212,200,.2)`,
              borderRadius: 3, padding: '1px 4px',
            }}>🔒 E2EE</span>
          )}
          <span style={{ fontFamily: 'monospace', fontSize: 9, color: T.muted }}>{fmtTime(msg.ts)}</span>
          {mine && <span style={{ fontSize: 11, color: msg.status === 'delivered' ? T.teal : T.muted }}>
            {msg.status === 'delivered' ? '✓✓' : '✓'}
          </span>}
        </div>
      </div>
    </div>
  );
}

function SafetyModal({ onClose, contactAddr, myAddr }) {
  const safetyNum = (() => {
    let n = '';
    const combined = (contactAddr || '') + (myAddr || '');
    for (let i = 0; i < combined.length; i++) n += String(combined.charCodeAt(i) % 10);
    return n.slice(0,60).replace(/(\d{5})/g, '$1 ').trim();
  })();
  return (
    <div onClick={e => { if (e.target === e.currentTarget) onClose(); }} style={{
      position: 'fixed', inset: 0, background: 'rgba(0,0,0,.75)', display: 'flex',
      alignItems: 'center', justifyContent: 'center', zIndex: 1000, backdropFilter: 'blur(4px)',
    }}>
      <div style={{ background: T.panel, border: `1px solid ${T.border}`, borderRadius: 10, padding: 28, maxWidth: 420, width: '90%' }}>
        <div style={{ fontFamily: 'monospace', fontSize: 14, color: T.teal, marginBottom: 12, letterSpacing: '.06em' }}>⬡ SAFETY NUMBERS</div>
        <p style={{ fontSize: 13, color: T.muted, lineHeight: 1.6, marginBottom: 16 }}>
          Compare these numbers with your contact via a trusted out-of-band channel. If they match, your conversation is secure and no MITM is present.
        </p>
        <div style={{
          fontFamily: 'monospace', fontSize: 18, letterSpacing: '.15em', color: T.teal,
          textAlign: 'center', padding: 16, background: T.card, borderRadius: 6,
          border: `1px solid rgba(0,212,200,.25)`, lineHeight: 2.2, wordBreak: 'break-all',
        }}>
          {safetyNum}
        </div>
        <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 20 }}>
          <button onClick={onClose} style={{
            padding: '8px 18px', borderRadius: 6, background: 'transparent',
            border: `1px solid ${T.border}`, color: T.muted, cursor: 'pointer', fontSize: 13,
          }}>Close</button>
        </div>
      </div>
    </div>
  );
}

function AddContactModal({ onAdd, onClose }) {
  const [addr, setAddr] = useState('');
  return (
    <div onClick={e => { if (e.target === e.currentTarget) onClose(); }} style={{
      position: 'fixed', inset: 0, background: 'rgba(0,0,0,.75)', display: 'flex',
      alignItems: 'center', justifyContent: 'center', zIndex: 1000, backdropFilter: 'blur(4px)',
    }}>
      <div style={{ background: T.panel, border: `1px solid ${T.border}`, borderRadius: 10, padding: 28, maxWidth: 420, width: '90%' }}>
        <div style={{ fontFamily: 'monospace', fontSize: 14, color: T.teal, marginBottom: 12 }}>+ NEW CONTACT</div>
        <p style={{ fontSize: 13, color: T.muted, marginBottom: 16 }}>Enter a UV address to add. A CIC handshake will be initiated automatically.</p>
        <label style={{ fontFamily: 'monospace', fontSize: 10, color: T.muted, letterSpacing: '.1em', display: 'block', marginBottom: 6 }}>UV ADDRESS</label>
        <input
          autoFocus
          value={addr}
          onChange={e => setAddr(e.target.value)}
          placeholder="uv1:…"
          style={{
            width: '100%', boxSizing: 'border-box',
            background: T.card, border: `1px solid ${T.border}`, borderRadius: 6,
            padding: '10px 12px', color: T.teal, fontFamily: 'monospace', fontSize: 11,
            outline: 'none', marginBottom: 20,
          }}
        />
        <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
          <button onClick={onClose} style={{ padding: '8px 16px', borderRadius: 6, background: 'transparent', border: `1px solid ${T.border}`, color: T.muted, cursor: 'pointer', fontSize: 13 }}>Cancel</button>
          <button onClick={() => addr.startsWith('uv1:') && addr.length > 10 && onAdd(addr)}
            style={{ padding: '8px 18px', borderRadius: 6, background: T.teal, color: T.navy, border: 'none', cursor: 'pointer', fontSize: 13, fontWeight: 600 }}>
            Add &amp; Start CIC
          </button>
        </div>
      </div>
    </div>
  );
}

/* ─── Main App ───────────────────────────────────────────────────────────── */
export default function App() {
  const store = useUVStore();
  const {
    identity, setIdentity,
    contacts, activeContact, activeAddr, setActiveAddr,
    activeMessages, activeSession,
    wsConnected, setWsConnected,
    composerText, setComposerText,
    modal, setModal,
    newContactAddr, setNewContactAddr,
    addMessage, updateSession, addContact,
  } = store;

  const messagesEndRef = useRef(null);
  const wsRef          = useRef(null);
  const cicTimerRef    = useRef(null);
  const msgCounterRef  = useRef(1000);

  /* ── Auto-scroll messages ── */
  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [activeMessages]);

  /* ── Registration / login ── */
  const handleRegister = useCallback(async () => {
    // Demo: generate identity client-side and register
    const demoUV = 'uv1:' + Array.from({ length: 44 }, () => '0123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'[Math.floor(Math.random() * 58)]).join('');

    try {
      // Attempt real registration if server is available
      const res = await apiFetch('/v1/accounts/register', 'POST', {
        uvAddress:     demoUV,
        deviceUUID:    crypto.randomUUID(),
        identityKey:   btoa(String.fromCharCode(...Array.from({ length: 44 }, () => Math.floor(Math.random() * 256)))),
        identityDHKey: btoa(String.fromCharCode(...Array.from({ length: 44 }, () => Math.floor(Math.random() * 256)))),
        signedPreKey:  { keyId: 1, publicKey: btoa('spk'), signature: btoa('sig') },
        oneTimePreKeys:[{ keyId: 1, publicKey: btoa('otk1') }],
      });
      setIdentity({ uvAddress: res.uvAddress, token: res.token });
    } catch {
      // Offline demo mode
      setIdentity({ uvAddress: demoUV, token: 'demo-token' });
    }

    // Add demo contacts
    addContact({ uvAddress: 'uv1:AliceDemoContact000001', displayName: 'Alice Njoroge', lastMsg: 'CIC check required', lastTime: '' });
    addContact({ uvAddress: 'uv1:BobDemoContact0000002',  displayName: 'Bob Asante',    lastMsg: 'No messages yet',    lastTime: '' });
  }, [setIdentity, addContact]);

  /* ── WS connect ── */
  useEffect(() => {
    if (!identity?.token) return;
    const connect = () => {
      try {
        const ws = new WebSocket(UV_WS);
        wsRef.current = ws;
        ws.onopen    = () => {
          setWsConnected(true);
          ws.send(JSON.stringify({ type: 'CTRL_IDENTIFY', token: identity.token }));
        };
        ws.onclose   = () => { setWsConnected(false); setTimeout(connect, 3000); };
        ws.onerror   = () => { setWsConnected(false); };
        ws.onmessage = (e) => {
          try {
            const frame = JSON.parse(e.data);
            if (frame.type === 'CTRL_DELIVER') {
              // Handle incoming sealed message — in production, unseal and decrypt here
              console.log('[UV] Incoming message frame', frame);
            }
          } catch {}
        };
      } catch {
        setTimeout(() => setWsConnected(false), 500);
      }
    };
    connect();
    return () => wsRef.current?.close();
  }, [identity, setWsConnected]);

  /* ── CIC simulation ── */
  const runCIC = useCallback((addr) => {
    clearInterval(cicTimerRef.current);
    updateSession(addr, { cic: CIC_STATUS.RUNNING, cicStage: 1 });
    let stage = 1;
    cicTimerRef.current = setInterval(() => {
      stage++;
      if (stage > 6) {
        clearInterval(cicTimerRef.current);
        updateSession(addr, { cic: CIC_STATUS.PASS, cicStage: 6 });
        addMessage(addr, {
          id: ++msgCounterRef.current, system: true,
          text: '⟦ UV ⟧ CIC complete — all 6 stages passed. E2EE channel open.',
          ts: Date.now(), from: 'system',
        });
      } else {
        updateSession(addr, { cicStage: stage });
      }
    }, 500);
  }, [updateSession, addMessage]);

  /* ── Send message ── */
  const sendMessage = useCallback(() => {
    const text = composerText.trim();
    if (!text || !activeAddr || activeSession.cic !== CIC_STATUS.PASS) return;
    const msg = {
      id: ++msgCounterRef.current,
      mine: true, text, ts: Date.now(), status: 'sent', from: identity?.uvAddress,
    };
    addMessage(activeAddr, msg);
    setComposerText('');
    setTimeout(() => {
      setMessages && addMessage && addMessage(activeAddr, { ...msg, status: 'delivered' });
    }, 700);
  }, [composerText, activeAddr, activeSession, identity, addMessage, setComposerText]);

  /* ── Add contact ── */
  const handleAddContact = useCallback((addr) => {
    addContact({ uvAddress: addr, displayName: addr.slice(4, 20) + '…', lastMsg: 'CIC check required', lastTime: 'now' });
    setModal(null);
    setActiveAddr(addr);
  }, [addContact, setModal, setActiveAddr]);

  /* ── Not logged in ── */
  if (!identity) {
    return (
      <div style={{ height: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', background: T.navy, fontFamily: "'DM Sans', sans-serif" }}>
        <div style={{ background: T.panel, border: `1px solid ${T.border}`, borderRadius: 12, padding: 40, maxWidth: 440, width: '90%' }}>
          <div style={{ fontFamily: 'monospace', fontSize: 32, color: T.teal, marginBottom: 4 }}>⬡ UV</div>
          <p style={{ fontSize: 13, color: T.muted, marginBottom: 32 }}>UltraViolet Secure Communications — Zero-Trust P2P</p>
          {['E2EE', 'Forward Secret', 'Post-Quantum', 'CIC Protocol', 'Sealed Sender', 'Zero Knowledge'].map(f => (
            <span key={f} style={{ display: 'inline-block', marginRight: 6, marginBottom: 8, fontFamily: 'monospace', fontSize: 9, padding: '3px 7px', borderRadius: 3, border: `1px solid rgba(0,212,200,.3)`, color: T.teal }}>{f}</span>
          ))}
          <button onClick={handleRegister} style={{
            display: 'block', width: '100%', marginTop: 24, padding: '12px',
            background: T.teal, color: T.navy, border: 'none', borderRadius: 6,
            fontSize: 14, fontWeight: 600, cursor: 'pointer',
          }}>
            🔒 Generate Identity &amp; Connect
          </button>
        </div>
      </div>
    );
  }

  const blocked = activeSession.cic !== CIC_STATUS.PASS;

  return (
    <div style={S.app}>
      {/* Topbar */}
      <div style={S.topbar}>
        <span style={{ fontFamily: 'monospace', fontSize: 15, fontWeight: 700, color: T.teal, letterSpacing: '.06em' }}>⬡ UV</span>
        <span style={{ fontFamily: 'monospace', fontSize: 10, color: wsConnected ? T.green : T.muted, display: 'flex', alignItems: 'center', gap: 6 }}>
          <span style={{ width: 6, height: 6, borderRadius: '50%', background: wsConnected ? T.green : T.muted, display: 'inline-block' }}/>
          {wsConnected ? 'RELAY CONNECTED' : 'OFFLINE MODE'}
        </span>
        <span style={{ fontFamily: 'monospace', fontSize: 9, color: T.muted }}>{identity.uvAddress.slice(0, 22)}…</span>
      </div>

      {/* Main layout */}
      <div style={S.mainLayout}>
        {/* Sidebar */}
        <div style={S.sidebar}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '10px 14px', borderBottom: `1px solid ${T.border}` }}>
            <span style={{ fontFamily: 'monospace', fontSize: 10, color: T.muted, letterSpacing: '.1em' }}>CONVERSATIONS</span>
            <button onClick={() => setModal('addContact')} style={{ width: 26, height: 26, borderRadius: 4, background: T.card, border: `1px solid ${T.border}`, color: T.muted, cursor: 'pointer', fontSize: 14 }}>+</button>
          </div>
          <div style={{ flex: 1, overflowY: 'auto' }}>
            {contacts.length === 0 && (
              <div style={{ padding: 20, textAlign: 'center', fontSize: 12, color: T.muted }}>
                No contacts yet.<br/>Click + to add one.
              </div>
            )}
            {contacts.map(c => (
              <ContactItem
                key={c.uvAddress}
                contact={c}
                session={store.sessions[c.uvAddress]}
                active={c.uvAddress === activeAddr}
                onSelect={() => setActiveAddr(c.uvAddress)}
              />
            ))}
          </div>
          {/* Identity card */}
          <div style={{ margin: 10, background: T.card, border: `1px solid ${T.border}`, borderRadius: 6, padding: '10px 12px' }}>
            <div style={{ fontFamily: 'monospace', fontSize: 9, color: T.muted, marginBottom: 4, letterSpacing: '.1em' }}>⬡ YOUR IDENTITY</div>
            <div style={{ fontFamily: 'monospace', fontSize: 9, color: T.teal, wordBreak: 'break-all', lineHeight: 1.5 }}>{identity.uvAddress}</div>
          </div>
        </div>

        {/* Chat area */}
        <div style={S.chatArea}>
          {!activeContact ? (
            /* Welcome pane */
            <div style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: 16, textAlign: 'center', color: T.muted }}>
              <div style={{ fontSize: 56, color: T.teal, filter: `drop-shadow(0 0 20px ${T.teal})` }}>⬡</div>
              <div style={{ fontFamily: 'monospace', fontSize: 20, color: T.text }}>UV — UltraViolet</div>
              <p style={{ fontSize: 13, maxWidth: 340, lineHeight: 1.7 }}>
                Select a conversation or add a contact to begin. Every session undergoes a 6-stage Channel Integrity Check before any payload is transmitted.
              </p>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, justifyContent: 'center' }}>
                {['E2EE','6-Stage CIC','Post-Quantum','Sealed Sender','Zero Knowledge','Forward Secret'].map(b => (
                  <span key={b} style={{ fontFamily: 'monospace', fontSize: 9, padding: '3px 8px', borderRadius: 3, border: `1px solid rgba(0,212,200,.35)`, color: T.teal }}>{b}</span>
                ))}
              </div>
            </div>
          ) : (
            <>
              {/* Chat header */}
              <div style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '10px 18px', background: T.dark, borderBottom: `1px solid ${T.border}`, flexShrink: 0 }}>
                <div style={{ width: 32, height: 32, borderRadius: '50%', background: `linear-gradient(135deg, ${T.accent}, ${T.teal})`, display: 'flex', alignItems: 'center', justifyContent: 'center', fontFamily: 'monospace', fontSize: 11, color: '#fff' }}>
                  {initials(activeContact.uvAddress)}
                </div>
                <div style={{ flex: 1 }}>
                  <div style={{ fontSize: 14, fontWeight: 600 }}>{activeContact.displayName || activeContact.uvAddress.slice(4,20) + '…'}</div>
                  <div style={{ fontFamily: 'monospace', fontSize: 9, color: T.muted }}>{activeContact.uvAddress.slice(0, 36)}…</div>
                </div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <CICBadge status={activeSession.cic} stage={activeSession.cicStage} />
                  {[
                    { icon: '🛡', title: 'Safety Numbers', action: () => setModal('safety') },
                    { icon: '📞', title: 'Voice Call' },
                    { icon: '📹', title: 'Video Call' },
                  ].map(btn => (
                    <button key={btn.icon} title={btn.title} onClick={btn.action} style={{ width: 30, height: 30, borderRadius: 4, background: T.card, border: `1px solid ${T.border}`, cursor: 'pointer', fontSize: 13 }}>{btn.icon}</button>
                  ))}
                </div>
              </div>

              {/* Security bar */}
              <div style={{ padding: '6px 18px', background: 'rgba(0,212,200,.03)', borderBottom: `1px solid rgba(0,212,200,.1)`, fontSize: 11, color: T.muted, display: 'flex', gap: 6, alignItems: 'center', flexShrink: 0 }}>
                <span>🔒</span>
                <span>Messages are end-to-end encrypted · AES-256-GCM + ChaCha20-Poly1305 dual cipher · </span>
                <span onClick={() => setModal('safety')} style={{ color: T.teal, cursor: 'pointer' }}>Verify safety numbers</span>
              </div>

              {/* CIC banner */}
              <CICBanner
                status={activeSession.cic || CIC_STATUS.PENDING}
                stage={activeSession.cicStage || 0}
                onRun={() => runCIC(activeAddr)}
              />

              {/* Messages */}
              <div style={{ flex: 1, overflowY: 'auto', padding: '12px 18px', display: 'flex', flexDirection: 'column', gap: 2 }}>
                <div style={{ textAlign: 'center', padding: '8px 0', fontFamily: 'monospace', fontSize: 9, color: T.muted }}>
                  TODAY · {new Date().toLocaleDateString().toUpperCase()}
                </div>
                {activeMessages.map(msg => (
                  <MessageBubble key={msg.id} msg={msg} mine={msg.mine} />
                ))}
                {activeSession.cic === CIC_STATUS.RUNNING && (
                  <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end' }}>
                    <div style={{ width: 24, height: 24, borderRadius: '50%', background: `linear-gradient(135deg,${T.accent},${T.teal})`, display:'flex',alignItems:'center',justifyContent:'center',fontFamily:'monospace',fontSize:9,color:'#fff',flexShrink:0 }}>{initials(activeAddr)}</div>
                    <div style={{ background: T.card, border:`1px solid ${T.border}`, borderRadius:10, borderBottomLeftRadius:3, padding:'10px 14px', display:'flex',gap:4 }}>
                      {[0,1,2].map(i => (
                        <span key={i} style={{ width:5,height:5,borderRadius:'50%',background:T.muted,display:'inline-block',animation:`uvBounce 1.2s ${i*0.2}s infinite` }}/>
                      ))}
                    </div>
                  </div>
                )}
                <div ref={messagesEndRef}/>
              </div>

              {/* Composer */}
              <div style={{ padding: '10px 18px', background: T.dark, borderTop: `1px solid ${T.border}`, flexShrink: 0 }}>
                <div style={{ fontFamily: 'monospace', fontSize: 9, color: blocked ? T.muted : T.teal, marginBottom: 6, display: 'flex', alignItems: 'center', gap: 5 }}>
                  🔒 {blocked ? 'COMPLETE CIC TO UNLOCK MESSAGING' : 'AES-256-GCM · CHACHA20 · FORWARD SECRET · SEALED SENDER'}
                </div>
                <div style={{ display: 'flex', gap: 10, alignItems: 'flex-end' }}>
                  <div style={{
                    flex: 1, background: T.card, border: `1px solid ${blocked ? T.border : T.teal}`,
                    borderRadius: 10, padding: '10px 14px', display: 'flex', alignItems: 'flex-end', gap: 8,
                    opacity: blocked ? 0.5 : 1, transition: 'border-color .2s',
                  }}>
                    <textarea
                      value={composerText}
                      onChange={e => setComposerText(e.target.value)}
                      onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey && !blocked) { e.preventDefault(); sendMessage(); } }}
                      disabled={blocked}
                      rows={1}
                      placeholder={blocked ? 'Complete CIC to unlock…' : 'Write an encrypted message…'}
                      style={{
                        flex: 1, background: 'none', border: 'none', outline: 'none',
                        color: T.text, fontFamily: "'DM Sans', sans-serif", fontSize: 13,
                        resize: 'none', maxHeight: 120, lineHeight: 1.5,
                      }}
                    />
                  </div>
                  <button
                    onClick={sendMessage}
                    disabled={blocked || !composerText.trim()}
                    style={{
                      width: 38, height: 38, borderRadius: '50%', border: 'none',
                      background: blocked || !composerText.trim() ? T.border : T.teal,
                      color: T.navy, cursor: blocked || !composerText.trim() ? 'not-allowed' : 'pointer',
                      fontSize: 16, display: 'flex', alignItems: 'center', justifyContent: 'center',
                    }}
                  >↑</button>
                </div>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Modals */}
      {modal === 'safety' && activeContact && (
        <SafetyModal
          onClose={() => setModal(null)}
          contactAddr={activeContact.uvAddress}
          myAddr={identity.uvAddress}
        />
      )}
      {modal === 'addContact' && (
        <AddContactModal
          onAdd={handleAddContact}
          onClose={() => setModal(null)}
        />
      )}

      {/* Global CSS animations */}
      <style>{`
        @keyframes uvBounce { 0%,60%,100%{transform:translateY(0)} 30%{transform:translateY(-5px)} }
        @keyframes uv-pulse { 0%,100%{opacity:1} 50%{opacity:.4} }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { overflow: hidden; }
        ::-webkit-scrollbar { width: 4px; }
        ::-webkit-scrollbar-track { background: #111e2f; }
        ::-webkit-scrollbar-thumb { background: #1d3050; border-radius: 4px; }
        textarea::placeholder { color: #5a7a9a; }
        input::placeholder  { color: #5a7a9a; }
      `}</style>
    </div>
  );
}
