import {
  forwardRef,
  useEffect,
  useImperativeHandle,
  useRef,
  useState,
} from "react";
import * as THREE from "three";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";
import { RoomEnvironment } from "three/addons/environments/RoomEnvironment.js";
import { feature, mesh } from "topojson-client";
import countries110m from "world-atlas/countries-110m.json";
import { ShieldAlert } from "lucide-react";
import type { GlobeEventCategory, GlobeSeverity, GlobeThreatEvent } from "../../services/globeApi";

export interface ThreatGlobeHandle {
  focusLocation: (lat: number, lon: number, distance?: number) => void;
  zoomIn: () => void;
  zoomOut: () => void;
  resetView: () => void;
}

export interface ThreatGlobeProps {
  events: GlobeThreatEvent[];
  selectedEventId: string | null;
  autoRotate: boolean;
  showArcs: boolean;
  onSelectEvent: (ev: GlobeThreatEvent) => void;
  onHoverEvent?: (ev: GlobeThreatEvent | null) => void;
  className?: string;
}

interface MarkerCluster {
  id: string;
  lat: number;
  lon: number;
  events: GlobeThreatEvent[];
  maxSeverity: GlobeSeverity;
  isCluster: boolean;
}

const GLOBE_RADIUS = 2.0;
const DEFAULT_CAMERA_DIST = 5.4;
const MIN_CAMERA_DIST = 2.75;
const MAX_CAMERA_DIST = 9.5;
const DEG2RAD = Math.PI / 180;

const SEVERITY_RANK: Record<GlobeSeverity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

const SEVERITY_HEX: Record<GlobeSeverity, number> = {
  CRITICAL: 0xff4057,
  HIGH: 0xff7b24,
  MEDIUM: 0xffb020,
  LOW: 0x00d4ff,
};

const SEVERITY_CSS: Record<GlobeSeverity, string> = {
  CRITICAL: "#ff4057",
  HIGH: "#ff7b24",
  MEDIUM: "#ffb020",
  LOW: "#00d4ff",
};

// Pre-allocated math helpers (zero GC inside animation loop)
const _up = new THREE.Vector3(0, 1, 0);
const _tmpVec = new THREE.Vector3();
const _tmpVec2 = new THREE.Vector3();
const _tmpQuat = new THREE.Quaternion();
const _tmpCamDir = new THREE.Vector3();
const _targetCamDir = new THREE.Vector3();

function latLonToVec3(lat: number, lon: number, radius: number, out = new THREE.Vector3()): THREE.Vector3 {
  const phi = (90 - lat) * DEG2RAD;
  const theta = (lon + 180) * DEG2RAD;
  out.set(
    -radius * Math.sin(phi) * Math.cos(theta),
    radius * Math.cos(phi),
    radius * Math.sin(phi) * Math.sin(theta),
  );
  return out;
}

function greatCircleDistanceDeg(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const p1 = lat1 * DEG2RAD;
  const p2 = lat2 * DEG2RAD;
  const dp = (lat2 - lat1) * DEG2RAD;
  const dl = (lon2 - lon1) * DEG2RAD;
  const a = Math.sin(dp / 2) ** 2 + Math.cos(p1) * Math.cos(p2) * Math.sin(dl / 2) ** 2;
  return (2 * Math.atan2(Math.sqrt(a), Math.sqrt(Math.max(0, 1 - a)))) / DEG2RAD;
}

function clusterEvents(events: GlobeThreatEvent[], thresholdDeg: number): MarkerCluster[] {
  if (events.length === 0) return [];
  const sorted = [...events].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  const clusters: MarkerCluster[] = [];

  for (const ev of sorted) {
    let matched: MarkerCluster | null = null;
    for (const c of clusters) {
      if (greatCircleDistanceDeg(c.lat, c.lon, ev.latitude, ev.longitude) <= thresholdDeg) {
        matched = c;
        break;
      }
    }
    if (matched) {
      const n = matched.events.length;
      matched.lat = (matched.lat * n + ev.latitude) / (n + 1);
      matched.lon = (matched.lon * n + ev.longitude) / (n + 1);
      matched.events.push(ev);
      matched.isCluster = true;
      if (SEVERITY_RANK[ev.severity] > SEVERITY_RANK[matched.maxSeverity]) {
        matched.maxSeverity = ev.severity;
      }
    } else {
      clusters.push({
        id: ev.event_id,
        lat: ev.latitude,
        lon: ev.longitude,
        events: [ev],
        maxSeverity: ev.severity,
        isCluster: false,
      });
    }
  }
  return clusters;
}

function detectSoftwareWebGL(): boolean {
  try {
    const canvas = document.createElement("canvas");
    const gl = canvas.getContext("webgl2") || canvas.getContext("webgl");
    if (!gl) return true;
    const ext = gl.getExtension("WEBGL_debug_renderer_info");
    const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
    const gpu = String(gl.getParameter(param));
    gl.getExtension("WEBGL_lose_context")?.loseContext();
    return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
  } catch {
    return true;
  }
}

// ---------------------------------------------------------------------------
// Procedural High-Res Earth Texture Triad from Real Natural Earth TopoJSON
// ---------------------------------------------------------------------------

function createEarthTextures(maxAnisotropy: number) {
  const width = 2048;
  const height = 1024;

  const colorCanvas = document.createElement("canvas");
  colorCanvas.width = width;
  colorCanvas.height = height;
  const ctx = colorCanvas.getContext("2d")!;

  const roughCanvas = document.createElement("canvas");
  roughCanvas.width = width;
  roughCanvas.height = height;
  const rctx = roughCanvas.getContext("2d")!;

  const bumpCanvas = document.createElement("canvas");
  bumpCanvas.width = width;
  bumpCanvas.height = height;
  const bctx = bumpCanvas.getContext("2d")!;

  // 1. Deep cyber-navy ocean gradient
  const oceanGrad = ctx.createLinearGradient(0, 0, 0, height);
  oceanGrad.addColorStop(0, "#051228");
  oceanGrad.addColorStop(0.18, "#040e21");
  oceanGrad.addColorStop(0.5, "#06152d");
  oceanGrad.addColorStop(0.82, "#040e21");
  oceanGrad.addColorStop(1, "#051228");
  ctx.fillStyle = oceanGrad;
  ctx.fillRect(0, 0, width, height);

  // Ocean is smooth & slightly reflective; land will be matte
  rctx.fillStyle = "#525252"; // roughness ~0.32
  rctx.fillRect(0, 0, width, height);

  bctx.fillStyle = "#181818";
  bctx.fillRect(0, 0, width, height);

  // Helper to project lon/lat to equirectangular pixel coordinates
  const toX = (lon: number) => ((lon + 180) / 360) * width;
  const toY = (lat: number) => ((90 - lat) / 180) * height;

  // Draw latitude/longitude graticule onto ocean texture
  ctx.strokeStyle = "rgba(0, 212, 255, 0.085)";
  ctx.lineWidth = 1;
  for (let lon = -180; lon <= 180; lon += 15) {
    const x = toX(lon);
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, height);
    ctx.stroke();
  }
  for (let lat = -75; lat <= 75; lat += 15) {
    const y = toY(lat);
    ctx.strokeStyle = lat === 0 ? "rgba(0, 212, 255, 0.22)" : "rgba(0, 212, 255, 0.085)";
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(width, y);
    ctx.stroke();
  }

  // Extract real country polygons from Natural Earth world-atlas TopoJSON
  const countriesGeo = feature(countries110m, countries110m.objects.countries);

  const drawRing = (c: CanvasRenderingContext2D, ring: number[][]) => {
    for (let i = 0; i < ring.length; i++) {
      const [lon, lat] = ring[i];
      const x = toX(lon);
      const y = toY(lat);
      if (i === 0) {
        c.moveTo(x, y);
      } else {
        // Avoid horizontal wrap artifacts across the antimeridian
        const prevLon = ring[i - 1][0];
        if (Math.abs(lon - prevLon) > 180) c.moveTo(x, y);
        else c.lineTo(x, y);
      }
    }
    c.closePath();
  };

  // Create a mask canvas to ensure procedural coastal shimmer & city lights stay strictly on land
  const landMaskCanvas = document.createElement("canvas");
  landMaskCanvas.width = width;
  landMaskCanvas.height = height;
  const mctx = landMaskCanvas.getContext("2d")!;
  mctx.fillStyle = "#000";
  mctx.fillRect(0, 0, width, height);

  // Subtle glowing continental bathymetry aura
  ctx.save();
  ctx.shadowColor = "rgba(0, 212, 255, 0.45)";
  ctx.shadowBlur = 10;
  ctx.fillStyle = "#0e294d";
  ctx.beginPath();
  for (const feat of countriesGeo.features) {
    if (feat.geometry.type === "Polygon") {
      const coords = feat.geometry.coordinates as number[][][];
      coords.forEach((ring) => drawRing(ctx, ring));
    } else if (feat.geometry.type === "MultiPolygon") {
      const coords = feat.geometry.coordinates as number[][][][];
      coords.forEach((poly) => poly.forEach((ring) => drawRing(ctx, ring)));
    }
  }
  ctx.fill();
  ctx.restore();

  // Fill land mask, roughness map, bump map & continent gradient
  const landGrad = ctx.createLinearGradient(0, 0, 0, height);
  landGrad.addColorStop(0, "#193a66");
  landGrad.addColorStop(0.25, "#112b4f");
  landGrad.addColorStop(0.5, "#0d2342");
  landGrad.addColorStop(0.75, "#112b4f");
  landGrad.addColorStop(1, "#193a66");

  ctx.fillStyle = landGrad;
  rctx.fillStyle = "#d4d4d4"; // land matte roughness ~0.83
  bctx.fillStyle = "#8e8e8e";
  mctx.fillStyle = "#ffffff";

  ctx.beginPath();
  rctx.beginPath();
  bctx.beginPath();
  mctx.beginPath();
  for (const feat of countriesGeo.features) {
    if (feat.geometry.type === "Polygon") {
      const coords = feat.geometry.coordinates as number[][][];
      for (const ring of coords) {
        drawRing(ctx, ring);
        drawRing(rctx, ring);
        drawRing(bctx, ring);
        drawRing(mctx, ring);
      }
    } else if (feat.geometry.type === "MultiPolygon") {
      const coords = feat.geometry.coordinates as number[][][][];
      for (const poly of coords) {
        for (const ring of poly) {
          drawRing(ctx, ring);
          drawRing(rctx, ring);
          drawRing(bctx, ring);
          drawRing(mctx, ring);
        }
      }
    }
  }
  ctx.fill();
  rctx.fill();
  bctx.fill();
  mctx.fill();

  // Crisp illuminated coastlines & borders baked directly into color texture
  ctx.strokeStyle = "rgba(56, 189, 248, 0.55)";
  ctx.lineWidth = 1.1;
  ctx.stroke();

  // Subtle continental tech-grid texture dots (only on land!)
  const maskData = mctx.getImageData(0, 0, width, height).data;
  let seed = 1337;
  const rand = () => {
    seed = (1664525 * seed + 1013904223) >>> 0;
    return seed / 0x100000000;
  };
  for (let i = 0; i < 4200; i++) {
    const px = Math.floor(rand() * width);
    const py = Math.floor(rand() * height);
    const lat = 90 - (py / height) * 180;
    // Concentrate ambient urban light speckles away from uninhabited polar ice caps
    if (Math.abs(lat) > 66) continue;
    const idx = (py * width + px) * 4;
    if (maskData[idx] > 128) {
      const r = rand() > 0.85 ? 1.5 : 0.8;
      ctx.fillStyle = rand() > 0.35 ? "rgba(125, 211, 252, 0.35)" : "rgba(255, 224, 150, 0.38)";
      ctx.fillRect(px, py, r, r);
    }
  }

  // Highlight major global cyber hubs gently (approximate real geographic anchors)
  const hubs: [number, number][] = [
    [40.71, -74.0], [37.77, -122.42], [51.51, -0.13], [50.11, 8.68], [52.37, 4.9],
    [48.86, 2.35], [19.08, 72.88], [12.97, 77.59], [28.61, 77.21], [1.35, 103.82],
    [35.68, 139.65], [37.57, 126.98], [-33.87, 151.21], [-23.55, -46.63], [25.2, 55.27],
    [-26.2, 28.05], [43.65, -79.38], [59.33, 18.07], [44.43, 26.1],
  ];
  for (const [lat, lon] of hubs) {
    const x = toX(lon);
    const y = toY(lat);
    const g = ctx.createRadialGradient(x, y, 0, x, y, 9);
    g.addColorStop(0, "rgba(0, 212, 255, 0.55)");
    g.addColorStop(0.5, "rgba(0, 212, 255, 0.14)");
    g.addColorStop(1, "rgba(0, 212, 255, 0)");
    ctx.fillStyle = g;
    ctx.beginPath();
    ctx.arc(x, y, 9, 0, Math.PI * 2);
    ctx.fill();
  }

  const colorMap = new THREE.CanvasTexture(colorCanvas);
  colorMap.colorSpace = THREE.SRGBColorSpace;
  colorMap.anisotropy = maxAnisotropy;
  colorMap.needsUpdate = true;

  const roughnessMap = new THREE.CanvasTexture(roughCanvas);
  roughnessMap.colorSpace = THREE.NoColorSpace;
  roughnessMap.anisotropy = maxAnisotropy;
  roughnessMap.needsUpdate = true;

  const bumpMap = new THREE.CanvasTexture(bumpCanvas);
  bumpMap.colorSpace = THREE.NoColorSpace;
  bumpMap.anisotropy = maxAnisotropy;
  bumpMap.needsUpdate = true;

  return { colorMap, roughnessMap, bumpMap };
}

function buildCountryBorderGeometry(radius: number): THREE.BufferGeometry {
  const borders = mesh(countries110m, countries110m.objects.countries);
  const positions: number[] = [];
  const a = new THREE.Vector3();
  const b = new THREE.Vector3();

  for (const line of borders.coordinates) {
    for (let i = 0; i < line.length - 1; i++) {
      const [lon1, lat1] = line[i];
      const [lon2, lat2] = line[i + 1];
      if (Math.abs(lon1 - lon2) > 180) continue;
      latLonToVec3(lat1, lon1, radius, a);
      latLonToVec3(lat2, lon2, radius, b);
      positions.push(a.x, a.y, a.z, b.x, b.y, b.z);
    }
  }
  const geo = new THREE.BufferGeometry();
  geo.setAttribute("position", new THREE.Float32BufferAttribute(positions, 3));
  return geo;
}

function buildGraticuleGeometry(radius: number): THREE.BufferGeometry {
  const positions: number[] = [];
  const p = new THREE.Vector3();
  const p2 = new THREE.Vector3();

  for (let lon = -180; lon < 180; lon += 30) {
    for (let lat = -85; lat < 85; lat += 5) {
      latLonToVec3(lat, lon, radius, p);
      latLonToVec3(lat + 5, lon, radius, p2);
      positions.push(p.x, p.y, p.z, p2.x, p2.y, p2.z);
    }
  }
  for (let lat = -60; lat <= 60; lat += 30) {
    for (let lon = -180; lon < 180; lon += 5) {
      latLonToVec3(lat, lon, radius, p);
      latLonToVec3(lat, lon + 5, radius, p2);
      positions.push(p.x, p.y, p.z, p2.x, p2.y, p2.z);
    }
  }
  const geo = new THREE.BufferGeometry();
  geo.setAttribute("position", new THREE.Float32BufferAttribute(positions, 3));
  return geo;
}

function createClusterSpriteTexture(count: number, hexColor: string): THREE.CanvasTexture {
  const size = 128;
  const c = document.createElement("canvas");
  c.width = size;
  c.height = size;
  const ctx = c.getContext("2d")!;

  const grad = ctx.createRadialGradient(size / 2, size / 2, 16, size / 2, size / 2, 60);
  grad.addColorStop(0, "rgba(7, 15, 31, 0.95)");
  grad.addColorStop(0.65, hexColor + "55");
  grad.addColorStop(1, "rgba(0, 0, 0, 0)");
  ctx.fillStyle = grad;
  ctx.beginPath();
  ctx.arc(size / 2, size / 2, 60, 0, Math.PI * 2);
  ctx.fill();

  ctx.strokeStyle = hexColor;
  ctx.lineWidth = 6;
  ctx.beginPath();
  ctx.arc(size / 2, size / 2, 36, 0, Math.PI * 2);
  ctx.stroke();

  ctx.fillStyle = "#061022";
  ctx.beginPath();
  ctx.arc(size / 2, size / 2, 33, 0, Math.PI * 2);
  ctx.fill();

  ctx.fillStyle = "#f1f5f9";
  ctx.font = "700 38px Inter, ui-sans-serif, system-ui, sans-serif";
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(String(count), size / 2, size / 2 + 1);

  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.needsUpdate = true;
  return tex;
}

function createMarkerMeshByCategory(category: GlobeEventCategory, colorHex: number): THREE.Object3D {
  const group = new THREE.Group();
  const coreMat = new THREE.MeshStandardMaterial({
    color: colorHex,
    emissive: colorHex,
    emissiveIntensity: 1.35,
    roughness: 0.2,
    metalness: 0.4,
  });

  switch (category) {
    case "email_phishing": {
      const diamond = new THREE.Mesh(new THREE.OctahedronGeometry(0.048, 0), coreMat);
      diamond.position.y = 0.09;
      const stem = new THREE.Mesh(new THREE.CylinderGeometry(0.006, 0.006, 0.07, 6), coreMat);
      stem.position.y = 0.035;
      group.add(stem, diamond);
      break;
    }
    case "sms_threat": {
      const pyramid = new THREE.Mesh(new THREE.ConeGeometry(0.042, 0.085, 3), coreMat);
      pyramid.position.y = 0.075;
      group.add(pyramid);
      break;
    }
    case "caller_reputation": {
      const ring = new THREE.Mesh(new THREE.TorusGeometry(0.044, 0.011, 10, 20), coreMat);
      ring.position.y = 0.075;
      ring.rotation.x = Math.PI / 3;
      const dot = new THREE.Mesh(new THREE.SphereGeometry(0.02, 10, 10), coreMat);
      dot.position.y = 0.075;
      group.add(ring, dot);
      break;
    }
    case "endpoint_alert": {
      const hex = new THREE.Mesh(new THREE.CylinderGeometry(0.042, 0.042, 0.032, 6), coreMat);
      hex.position.y = 0.07;
      const spire = new THREE.Mesh(new THREE.CylinderGeometry(0.008, 0.012, 0.06, 6), coreMat);
      spire.position.y = 0.03;
      group.add(spire, hex);
      break;
    }
    case "correlated_incident": {
      const spire = new THREE.Mesh(new THREE.CylinderGeometry(0.01, 0.016, 0.16, 8), coreMat);
      spire.position.y = 0.08;
      const orb = new THREE.Mesh(new THREE.SphereGeometry(0.042, 16, 16), coreMat);
      orb.position.y = 0.17;
      const collar = new THREE.Mesh(new THREE.TorusGeometry(0.072, 0.008, 8, 28), coreMat);
      collar.rotation.x = Math.PI / 2;
      collar.position.y = 0.17;
      group.add(spire, orb, collar);
      break;
    }
    default: {
      const pin = new THREE.Mesh(new THREE.CylinderGeometry(0.007, 0.011, 0.095, 8), coreMat);
      pin.position.y = 0.048;
      const head = new THREE.Mesh(new THREE.SphereGeometry(0.032, 14, 14), coreMat);
      head.position.y = 0.105;
      group.add(pin, head);
      break;
    }
  }

  return group;
}

function disposeObjectTree(obj: THREE.Object3D) {
  obj.traverse((child) => {
    if (child instanceof THREE.Mesh || child instanceof THREE.Line || child instanceof THREE.Points) {
      child.geometry.dispose();
      const mats = Array.isArray(child.material) ? child.material : [child.material];
      mats.forEach((m) => {
        if ("map" in m && m.map instanceof THREE.Texture) m.map.dispose();
        m.dispose();
      });
    } else if (child instanceof THREE.Sprite) {
      if (child.material.map) child.material.map.dispose();
      child.material.dispose();
    }
  });
}

// ---------------------------------------------------------------------------
// Reusable Interactive 3D Globe Component
// ---------------------------------------------------------------------------

export const ThreatGlobe3D = forwardRef<ThreatGlobeHandle, ThreatGlobeProps>(function ThreatGlobe3D(
  { events, selectedEventId, autoRotate, showArcs, onSelectEvent, onHoverEvent, className = "" },
  ref,
) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const [webglError, setWebglError] = useState(false);

  const propsRef = useRef({ events, selectedEventId, autoRotate, showArcs, onSelectEvent, onHoverEvent });
  propsRef.current = { events, selectedEventId, autoRotate, showArcs, onSelectEvent, onHoverEvent };

  const controlsRef = useRef<OrbitControls | null>(null);
  const cameraRef = useRef<THREE.PerspectiveCamera | null>(null);
  const focusGoalRef = useRef<{ dir: THREE.Vector3; distance: number } | null>(null);
  const rebuildMarkersRef = useRef<((forceThreshold?: number) => void) | null>(null);
  const lastClusterKeyRef = useRef<string>("");

  useImperativeHandle(ref, () => ({
    focusLocation(lat: number, lon: number, distance = 3.85) {
      const dir = latLonToVec3(lat, lon, 1).normalize();
      focusGoalRef.current = {
        dir,
        distance: THREE.MathUtils.clamp(distance, MIN_CAMERA_DIST, MAX_CAMERA_DIST),
      };
    },
    zoomIn() {
      const cam = cameraRef.current;
      const ctrl = controlsRef.current;
      if (!cam || !ctrl) return;
      const dir = cam.position.clone().sub(ctrl.target).normalize();
      const nextDist = THREE.MathUtils.clamp(cam.position.distanceTo(ctrl.target) * 0.78, MIN_CAMERA_DIST, MAX_CAMERA_DIST);
      focusGoalRef.current = { dir, distance: nextDist };
    },
    zoomOut() {
      const cam = cameraRef.current;
      const ctrl = controlsRef.current;
      if (!cam || !ctrl) return;
      const dir = cam.position.clone().sub(ctrl.target).normalize();
      const nextDist = THREE.MathUtils.clamp(cam.position.distanceTo(ctrl.target) * 1.28, MIN_CAMERA_DIST, MAX_CAMERA_DIST);
      focusGoalRef.current = { dir, distance: nextDist };
    },
    resetView() {
      const dir = latLonToVec3(22, 22, 1).normalize();
      focusGoalRef.current = { dir, distance: DEFAULT_CAMERA_DIST };
    },
  }));

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    let renderer: THREE.WebGLRenderer;
    const isSoftwareGl = detectSoftwareWebGL();
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: !isSoftwareGl,
        powerPreference: "high-performance",
        alpha: false,
      });
    } catch {
      setWebglError(true);
      return;
    }

    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.12;
    renderer.setPixelRatio(isSoftwareGl ? 1 : Math.min(window.devicePixelRatio, 2));
    renderer.setClearColor(0x030814, 1);

    const width = container.clientWidth || 800;
    const height = container.clientHeight || 520;
    renderer.setSize(width, height);
    container.innerHTML = "";
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x030814);

    // Studio environment reflection for realistic ocean & marker metal highlights
    const pmremGenerator = new THREE.PMREMGenerator(renderer);
    scene.environment = pmremGenerator.fromScene(new RoomEnvironment(), 0.04).texture;
    pmremGenerator.dispose();

    const camera = new THREE.PerspectiveCamera(40, width / height, 0.1, 100);
    latLonToVec3(22, 22, DEFAULT_CAMERA_DIST, camera.position);
    cameraRef.current = camera;

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = !isSoftwareGl;
    controls.dampingFactor = 0.055;
    controls.enablePan = true;
    controls.enableZoom = true;
    controls.enableRotate = true;
    controls.minDistance = MIN_CAMERA_DIST;
    controls.maxDistance = MAX_CAMERA_DIST;
    controls.rotateSpeed = 0.55;
    controls.zoomSpeed = 0.85;
    controls.autoRotateSpeed = 0.45;
    controls.autoRotate = propsRef.current.autoRotate && !isSoftwareGl;
    controlsRef.current = controls;

    // Cancel smooth camera fly-to whenever the user grabs or scrolls manually
    const onControlStart = () => {
      focusGoalRef.current = null;
    };
    controls.addEventListener("start", onControlStart);

    // Balanced warm/cool cyber-studio lighting rig
    const hemi = new THREE.HemisphereLight(0x7cc4ff, 0x0b162d, 0.95);
    scene.add(hemi);

    const sunKey = new THREE.DirectionalLight(0xeef6ff, 2.2);
    sunKey.position.set(8, 5, 6);
    scene.add(sunKey);

    const cyanRim = new THREE.DirectionalLight(0x00d4ff, 0.95);
    cyanRim.position.set(-7, -2, -6);
    scene.add(cyanRim);

    // Deep-space starfield backdrop
    const starCount = 1100;
    const starPos = new Float32Array(starCount * 3);
    const starCol = new Float32Array(starCount * 3);
    for (let i = 0; i < starCount; i++) {
      const r = 18 + Math.random() * 14;
      const u = Math.random();
      const v = Math.random();
      const theta = 2 * Math.PI * u;
      const phi = Math.acos(2 * v - 1);
      starPos[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      starPos[i * 3 + 1] = r * Math.cos(phi);
      starPos[i * 3 + 2] = r * Math.sin(phi) * Math.sin(theta);
      const tint = 0.65 + Math.random() * 0.35;
      starCol[i * 3] = tint * 0.82;
      starCol[i * 3 + 1] = tint * 0.92;
      starCol[i * 3 + 2] = tint;
    }
    const starGeo = new THREE.BufferGeometry();
    starGeo.setAttribute("position", new THREE.BufferAttribute(starPos, 3));
    starGeo.setAttribute("color", new THREE.BufferAttribute(starCol, 3));
    const starMat = new THREE.PointsMaterial({
      size: 0.08,
      vertexColors: true,
      transparent: true,
      opacity: 0.72,
      depthWrite: false,
    });
    scene.add(new THREE.Points(starGeo, starMat));

    // Globe Group
    const globeGroup = new THREE.Group();
    scene.add(globeGroup);

    const maxAniso = renderer.capabilities.getMaxAnisotropy();
    const { colorMap, roughnessMap, bumpMap } = createEarthTextures(maxAniso);

    const earthGeo = new THREE.SphereGeometry(GLOBE_RADIUS, 72, 72);
    const earthMat = new THREE.MeshStandardMaterial({
      map: colorMap,
      roughnessMap,
      bumpMap,
      bumpScale: 0.025,
      metalness: 0.12,
      roughness: 0.95,
    });
    const earthMesh = new THREE.Mesh(earthGeo, earthMat);
    globeGroup.add(earthMesh);

    // 3D Illuminated Country Borders
    const borderGeo = buildCountryBorderGeometry(GLOBE_RADIUS * 1.003);
    const borderMat = new THREE.LineBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.58,
    });
    globeGroup.add(new THREE.LineSegments(borderGeo, borderMat));

    // 3D Geographical Graticule Grid
    const gridGeo = buildGraticuleGeometry(GLOBE_RADIUS * 1.006);
    const gridMat = new THREE.LineBasicMaterial({
      color: 0x0ea5e9,
      transparent: true,
      opacity: 0.14,
    });
    globeGroup.add(new THREE.LineSegments(gridGeo, gridMat));

    // Inner Atmospheric Fresnel Rim Glow
    const innerAtmoGeo = new THREE.SphereGeometry(GLOBE_RADIUS * 1.015, 64, 64);
    const innerAtmoMat = new THREE.ShaderMaterial({
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
      vertexShader: `
        varying vec3 vNormal;
        varying vec3 vViewPos;
        void main() {
          vNormal = normalize(normalMatrix * normal);
          vec4 mvPos = modelViewMatrix * vec4(position, 1.0);
          vViewPos = -mvPos.xyz;
          gl_Position = projectionMatrix * mvPos;
        }
      `,
      fragmentShader: `
        varying vec3 vNormal;
        varying vec3 vViewPos;
        void main() {
          vec3 viewDir = normalize(vViewPos);
          float rim = 1.0 - max(0.0, dot(viewDir, vNormal));
          float intensity = pow(rim, 3.6) * 0.62;
          gl_FragColor = vec4(vec3(0.06, 0.72, 1.0) * intensity, intensity);
        }
      `,
    });
    globeGroup.add(new THREE.Mesh(innerAtmoGeo, innerAtmoMat));

    // Outer Halo Atmosphere Shell
    const outerAtmoGeo = new THREE.SphereGeometry(GLOBE_RADIUS * 1.13, 64, 64);
    const outerAtmoMat = new THREE.ShaderMaterial({
      side: THREE.BackSide,
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
      vertexShader: `
        varying vec3 vNormal;
        varying vec3 vViewPos;
        void main() {
          vNormal = normalize(normalMatrix * normal);
          vec4 mvPos = modelViewMatrix * vec4(position, 1.0);
          vViewPos = -mvPos.xyz;
          gl_Position = projectionMatrix * mvPos;
        }
      `,
      fragmentShader: `
        varying vec3 vNormal;
        varying vec3 vViewPos;
        void main() {
          vec3 viewDir = normalize(vViewPos);
          float intensity = pow(max(0.0, 0.65 - dot(vNormal, -viewDir)), 3.2) * 0.82;
          gl_FragColor = vec4(0.04, 0.54, 0.96, intensity * 0.75);
        }
      `,
    });
    globeGroup.add(new THREE.Mesh(outerAtmoGeo, outerAtmoMat));

    // Dynamic Layers
    const markersGroup = new THREE.Group();
    const arcsGroup = new THREE.Group();
    globeGroup.add(arcsGroup, markersGroup);

    let hitProxies: THREE.Object3D[] = [];
    let pulseRings: Array<{ mesh: THREE.Mesh; phase: number; baseScale: number }> = [];
    let arcPackets: Array<{ mesh: THREE.Mesh; curve: THREE.QuadraticBezierCurve3; speed: number; offset: number }> = [];

    const rebuildMarkers = (forcedThreshold?: number) => {
      disposeObjectTree(markersGroup);
      disposeObjectTree(arcsGroup);
      markersGroup.clear();
      arcsGroup.clear();
      hitProxies = [];
      pulseRings = [];
      arcPackets = [];

      const { events: evList, selectedEventId: selId, showArcs: arcsVisible } = propsRef.current;
      const dist = camera.position.length();
      // Zoom-aware angular clustering threshold (tighter when zoomed in)
      const thresholdDeg = forcedThreshold ?? (dist > 6.6 ? 16 : dist > 4.6 ? 9 : dist > 3.5 ? 4 : 1.5);
      const clusters = clusterEvents(evList, thresholdDeg);

      const hitMat = new THREE.MeshBasicMaterial({ visible: false });

      for (const cl of clusters) {
        const pos = latLonToVec3(cl.lat, cl.lon, GLOBE_RADIUS * 1.004);
        const normal = pos.clone().normalize();
        const hex = SEVERITY_HEX[cl.maxSeverity];
        const css = SEVERITY_CSS[cl.maxSeverity];

        const holder = new THREE.Group();
        holder.position.copy(pos);
        _tmpQuat.setFromUnitVectors(_up, normal);
        holder.quaternion.copy(_tmpQuat);

        if (cl.isCluster) {
          // Sleek clustered badge sprite
          const spriteTex = createClusterSpriteTexture(cl.events.length, css);
          const spriteMat = new THREE.SpriteMaterial({
            map: spriteTex,
            transparent: true,
            depthTest: true,
          });
          const sprite = new THREE.Sprite(spriteMat);
          sprite.position.set(0, 0.1, 0);
          sprite.scale.set(0.24, 0.24, 1);
          holder.add(sprite);

          const proxy = new THREE.Mesh(new THREE.SphereGeometry(0.14, 10, 10), hitMat);
          proxy.position.set(0, 0.1, 0);
          proxy.userData = { cluster: cl };
          holder.add(proxy);
          hitProxies.push(proxy);
        } else {
          const ev = cl.events[0];
          const isSelected = ev.event_id === selId;
          const marker = createMarkerMeshByCategory(ev.event_category, hex);
          if (isSelected) marker.scale.setScalar(1.42);
          holder.add(marker);

          // Ground contact glow ring
          const ringGeo = new THREE.RingGeometry(0.036, 0.056, 24);
          const ringMat = new THREE.MeshBasicMaterial({
            color: hex,
            side: THREE.DoubleSide,
            transparent: true,
            opacity: isSelected ? 0.92 : 0.65,
            depthWrite: false,
          });
          const ring = new THREE.Mesh(ringGeo, ringMat);
          ring.rotation.x = -Math.PI / 2;
          ring.position.y = 0.008;
          holder.add(ring);

          if (isSelected || ev.severity === "CRITICAL" || ev.severity === "HIGH") {
            const pGeo = new THREE.RingGeometry(0.04, 0.06, 28);
            const pMat = new THREE.MeshBasicMaterial({
              color: hex,
              side: THREE.DoubleSide,
              transparent: true,
              opacity: 0.7,
              depthWrite: false,
            });
            const pMesh = new THREE.Mesh(pGeo, pMat);
            pMesh.rotation.x = -Math.PI / 2;
            pMesh.position.y = 0.012;
            holder.add(pMesh);
            pulseRings.push({
              mesh: pMesh,
              phase: Math.random() * Math.PI * 2,
              baseScale: isSelected ? 1.35 : 1.0,
            });
          }

          const proxy = new THREE.Mesh(new THREE.SphereGeometry(0.115, 10, 10), hitMat);
          proxy.position.set(0, 0.08, 0);
          proxy.userData = { event: ev };
          holder.add(proxy);
          hitProxies.push(proxy);
        }

        markersGroup.add(holder);
      }

      // Great-circle connecting arcs + traveling energy packets
      if (arcsVisible) {
        for (const ev of evList) {
          if (ev.dest_latitude == null || ev.dest_longitude == null) continue;
          const start = latLonToVec3(ev.latitude, ev.longitude, GLOBE_RADIUS * 1.008);
          const end = latLonToVec3(ev.dest_latitude, ev.dest_longitude, GLOBE_RADIUS * 1.008);
          const angDist = start.angleTo(end);
          const midHeight = GLOBE_RADIUS + Math.min(1.05, 0.22 + angDist * 0.42);
          const mid = start.clone().add(end).multiplyScalar(0.5).normalize().multiplyScalar(midHeight);

          const curve = new THREE.QuadraticBezierCurve3(start, mid, end);
          const pts = curve.getPoints(48);
          const arcGeo = new THREE.BufferGeometry().setFromPoints(pts);
          const isSelected = ev.event_id === selId;
          const arcColor = SEVERITY_HEX[ev.severity];
          const arcMat = new THREE.LineBasicMaterial({
            color: arcColor,
            transparent: true,
            opacity: isSelected ? 0.92 : 0.42,
            depthWrite: false,
          });
          arcsGroup.add(new THREE.Line(arcGeo, arcMat));

          // Subtle destination dot
          const dstMesh = new THREE.Mesh(
            new THREE.SphereGeometry(0.022, 8, 8),
            new THREE.MeshBasicMaterial({ color: 0x00d4ff, transparent: true, opacity: 0.72 }),
          );
          dstMesh.position.copy(end);
          arcsGroup.add(dstMesh);

          // Animated pulse packet gliding along arc
          const pkt = new THREE.Mesh(
            new THREE.SphereGeometry(isSelected ? 0.032 : 0.024, 10, 10),
            new THREE.MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.95 }),
          );
          arcsGroup.add(pkt);
          arcPackets.push({
            mesh: pkt,
            curve,
            speed: isSelected ? 0.36 : 0.18 + (ev.risk_score / 100) * 0.16,
            offset: Math.random(),
          });
        }
      }

      lastClusterKeyRef.current = `${thresholdDeg}:${evList.length}:${selId ?? ""}:${arcsVisible}`;
    };

    rebuildMarkersRef.current = rebuildMarkers;
    rebuildMarkers();

    if (!isSoftwareGl) {
      renderer.compile(scene, camera);
    }

    // Raycasting for crisp hover & click interaction
    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();
    let pointerDownPos = { x: 0, y: 0 };
    let lastHoverTime = 0;

    const updatePointer = (e: PointerEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
    };

    const onPointerDown = (e: PointerEvent) => {
      pointerDownPos = { x: e.clientX, y: e.clientY };
    };

    const onPointerMove = (e: PointerEvent) => {
      const now = performance.now();
      if (now - lastHoverTime < 60) return;
      lastHoverTime = now;
      updatePointer(e);
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(hitProxies, false);
      if (hits.length > 0) {
        renderer.domElement.style.cursor = "pointer";
        const data = hits[0].object.userData as { event?: GlobeThreatEvent; cluster?: MarkerCluster };
        if (data.event) propsRef.current.onHoverEvent?.(data.event);
        else propsRef.current.onHoverEvent?.(null);
      } else {
        renderer.domElement.style.cursor = "grab";
        propsRef.current.onHoverEvent?.(null);
      }
    };

    const onPointerUp = (e: PointerEvent) => {
      const dx = e.clientX - pointerDownPos.x;
      const dy = e.clientY - pointerDownPos.y;
      if (Math.hypot(dx, dy) > 6) return; // drag, not click

      updatePointer(e);
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(hitProxies, false);
      if (hits.length === 0) return;

      const data = hits[0].object.userData as { event?: GlobeThreatEvent; cluster?: MarkerCluster };
      if (data.cluster) {
        const dir = latLonToVec3(data.cluster.lat, data.cluster.lon, 1).normalize();
        const nextDist = Math.max(MIN_CAMERA_DIST + 0.15, camera.position.length() * 0.65);
        focusGoalRef.current = { dir, distance: nextDist };
      } else if (data.event) {
        const dir = latLonToVec3(data.event.latitude, data.event.longitude, 1).normalize();
        focusGoalRef.current = {
          dir,
          distance: Math.min(camera.position.length(), 4.15),
        };
        propsRef.current.onSelectEvent(data.event);
      }
    };

    renderer.domElement.style.cursor = "grab";
    renderer.domElement.addEventListener("pointerdown", onPointerDown);
    renderer.domElement.addEventListener("pointermove", onPointerMove);
    renderer.domElement.addEventListener("pointerup", onPointerUp);

    // Responsive ResizeObserver
    const resizeObserver = new ResizeObserver((entries) => {
      const entry = entries[0];
      if (!entry) return;
      const w = Math.max(200, Math.floor(entry.contentRect.width));
      const h = Math.max(200, Math.floor(entry.contentRect.height));
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    });
    resizeObserver.observe(container);

    // Animation loop with software WebGL pacing discipline
    let frameId = 0;
    let disposed = false;
    let elapsed = 0;
    let lastTime = performance.now();
    let lastTier = -1;

    function afterDraw(cb: () => void) {
      const gl = renderer.getContext() as WebGL2RenderingContext;
      const sync = typeof gl.fenceSync === "function" ? gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0) : null;
      if (sync) gl.flush();
      const poll = () => {
        if (disposed) {
          if (sync) gl.deleteSync(sync);
          return;
        }
        const state = sync && gl.getSyncParameter(sync, gl.SYNC_STATUS);
        if (state === gl.UNSIGNALED) {
          frameId = window.setTimeout(poll, 5);
        } else {
          if (sync) gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 80);
        }
      };
      frameId = window.setTimeout(poll, 5);
    }

    function tick() {
      if (disposed) return;
      const now = performance.now();
      const dt = Math.min(0.05, (now - lastTime) / 1000);
      lastTime = now;
      elapsed += dt;

      // Sync autoRotate toggle cleanly
      controls.autoRotate = propsRef.current.autoRotate && !focusGoalRef.current && !isSoftwareGl;

      // Smooth damped camera fly-to transition
      if (focusGoalRef.current) {
        const goal = focusGoalRef.current;
        const curDist = camera.position.length();
        _tmpCamDir.copy(camera.position).normalize();
        _targetCamDir.copy(goal.dir).normalize();
        const dampAlpha = 1 - Math.exp(-4.8 * dt);
        _tmpCamDir.lerp(_targetCamDir, dampAlpha).normalize();
        const nextDist = THREE.MathUtils.damp(curDist, goal.distance, 4.8, dt);
        camera.position.copy(_tmpCamDir).multiplyScalar(nextDist);
        controls.target.lerp(_tmpVec.set(0, 0, 0), dampAlpha);

        if (_tmpCamDir.distanceTo(_targetCamDir) < 0.008 && Math.abs(nextDist - goal.distance) < 0.02) {
          camera.position.copy(_targetCamDir).multiplyScalar(goal.distance);
          focusGoalRef.current = null;
        }
      }

      controls.update();

      // Re-cluster when zoom tier crosses thresholds
      const dist = camera.position.length();
      const tier = dist > 6.6 ? 16 : dist > 4.6 ? 9 : dist > 3.5 ? 4 : 1.5;
      if (tier !== lastTier) {
        lastTier = tier;
        rebuildMarkers(tier);
      }

      // Restrained pulsing rings on selected / critical markers
      for (let i = 0; i < pulseRings.length; i++) {
        const pr = pulseRings[i];
        const t = (elapsed * 0.9 + pr.phase) % (Math.PI * 2);
        const norm = (t / (Math.PI * 2));
        const s = pr.baseScale * (1 + norm * 2.1);
        pr.mesh.scale.set(s, s, 1);
        (pr.mesh.material as THREE.MeshBasicMaterial).opacity = (1 - norm) * 0.62;
      }

      // Smooth traveling energy packets along arcs
      for (let i = 0; i < arcPackets.length; i++) {
        const pkt = arcPackets[i];
        const u = (elapsed * pkt.speed + pkt.offset) % 1;
        pkt.curve.getPoint(u, _tmpVec2);
        pkt.mesh.position.copy(_tmpVec2);
      }

      renderer.render(scene, camera);

      if (isSoftwareGl) afterDraw(tick);
      else frameId = requestAnimationFrame(tick);
    }

    frameId = requestAnimationFrame(tick);

    return () => {
      disposed = true;
      cancelAnimationFrame(frameId);
      clearTimeout(frameId);
      resizeObserver.disconnect();
      controls.removeEventListener("start", onControlStart);
      controls.dispose();
      renderer.domElement.removeEventListener("pointerdown", onPointerDown);
      renderer.domElement.removeEventListener("pointermove", onPointerMove);
      renderer.domElement.removeEventListener("pointerup", onPointerUp);
      disposeObjectTree(globeGroup);
      starGeo.dispose();
      starMat.dispose();
      colorMap.dispose();
      roughnessMap.dispose();
      bumpMap.dispose();
      if (scene.environment) scene.environment.dispose();
      renderer.dispose();
    };
  }, []);

  // Refresh markers & arcs cleanly whenever filtered events, selection, or arcs toggle changes
  useEffect(() => {
    rebuildMarkersRef.current?.();
  }, [events, selectedEventId, showArcs]);

  if (webglError) {
    return (
      <div className={`flex h-full w-full flex-col items-center justify-center rounded-xl border border-line bg-[#030814] p-6 text-center ${className}`}>
        <ShieldAlert className="h-9 w-9 text-warn" />
        <p className="mt-2 text-sm font-semibold text-ink">3D WebGL Renderer Unavailable</p>
        <p className="mt-1 max-w-sm text-xs text-muted">
          Enable hardware acceleration or use a WebGL-capable browser to render the interactive 3D threat globe.
        </p>
      </div>
    );
  }

  return <div ref={mountRef} className={`h-full w-full select-none overflow-hidden ${className}`} />;
});
