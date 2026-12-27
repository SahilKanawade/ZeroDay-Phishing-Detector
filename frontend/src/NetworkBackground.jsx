import { useEffect, useRef } from "react";

// Simplified lon/lat continent polygons (degrees) used to generate a crisp,
// watermark-free dotted world map silhouette.
const CONTINENT_POLYGONS = [
  // North America
  [[-168, 66], [-160, 71], [-135, 70], [-110, 70], [-90, 68], [-78, 62], [-60, 52], [-66, 44], [-75, 36], [-81, 25], [-86, 21], [-97, 22], [-104, 19], [-110, 24], [-117, 32], [-124, 41], [-125, 49], [-138, 59], [-152, 60]],
  // Greenland
  [[-55, 60], [-42, 60], [-22, 70], [-20, 81], [-50, 83], [-68, 76]],
  // South America
  [[-79, 9], [-72, 11], [-60, 8], [-50, 1], [-35, -6], [-39, -18], [-44, -23], [-53, -34], [-65, -45], [-68, -55], [-74, -50], [-72, -35], [-71, -18], [-81, -5]],
  // Europe
  [[-9, 37], [-9, 43], [-2, 48], [6, 54], [10, 58], [5, 62], [18, 69], [30, 70], [42, 66], [42, 50], [28, 46], [26, 40], [18, 40], [12, 43], [5, 43], [0, 38]],
  // UK & Ireland
  [[-10, 52], [-5, 58], [1, 56], [1, 51], [-5, 50]],
  // Africa
  [[-17, 15], [-16, 21], [-6, 35], [10, 37], [25, 32], [33, 31], [43, 12], [51, 12], [41, -4], [40, -16], [35, -26], [27, -34], [18, -34], [14, -22], [11, -6], [8, 4], [-2, 5], [-10, 5]],
  // Asia
  [[27, 41], [42, 41], [42, 66], [65, 70], [105, 73], [140, 72], [170, 66], [160, 56], [142, 54], [135, 42], [126, 35], [122, 31], [118, 22], [108, 18], [104, 1], [100, 14], [90, 22], [80, 10], [72, 20], [66, 25], [56, 26], [50, 14], [36, 32]],
  // Japan
  [[130, 31], [136, 34], [141, 38], [145, 44], [140, 41], [135, 36]],
  // Indonesia / SE Asia islands
  [[96, 5], [105, -6], [118, -8], [126, -6], [116, 1], [103, 1]],
  // Australia
  [[114, -22], [129, -14], [142, -11], [153, -27], [149, -37], [138, -36], [125, -33], [114, -34]],
  // New Zealand
  [[167, -46], [173, -41], [178, -37], [173, -35], [168, -42]],
];

function pointInPolygon(lon, lat, polygon) {
  let inside = false;
  for (let i = 0, j = polygon.length - 1; i < polygon.length; j = i++) {
    const [xi, yi] = polygon[i];
    const [xj, yj] = polygon[j];
    const intersect =
      yi > lat !== yj > lat &&
      lon < ((xj - xi) * (lat - yi)) / (yj - yi + 1e-9) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}

function isLand(lon, lat) {
  return CONTINENT_POLYGONS.some((poly) => pointInPolygon(lon, lat, poly));
}

function buildMapDots() {
  const dots = [];
  const stepLon = 4.2;
  const stepLat = 4.0;
  for (let lat = -56; lat <= 80; lat += stepLat) {
    const rowOffset = (Math.round(lat / stepLat) % 2) * (stepLon * 0.5);
    for (let lon = -180 + rowOffset; lon <= 180; lon += stepLon) {
      if (isLand(lon, lat)) {
        dots.push({
          nx: (lon + 180) / 360,
          ny: (86 - lat) / 146,
          phase: (lon * 0.07 + lat * 0.11) % (Math.PI * 2),
          size: (Math.abs(Math.sin(lon * 12.9898 + lat * 78.233)) % 1) * 0.9 + 1.15,
        });
      }
    }
  }
  return dots;
}

const MAP_DOTS = buildMapDots();

function createMeshNodes(count) {
  return Array.from({ length: count }, (_, i) => {
    const seed = (i + 1) * 1.6180339;
    return {
      x: (seed * 97.3) % 1,
      y: ((seed * 53.7) % 0.88) + 0.06,
      vx: ((Math.sin(seed * 4.1) * 0.5) * 0.00018),
      vy: ((Math.cos(seed * 3.7) * 0.5) * 0.00012),
      r: 1.5 + (i % 3) * 0.55,
      phase: seed % (Math.PI * 2),
    };
  });
}

function createArcs(count) {
  const hubs = [
    [0.24, 0.34], // North America East
    [0.18, 0.38], // North America West
    [0.33, 0.68], // South America
    [0.52, 0.27], // Europe
    [0.56, 0.54], // Africa
    [0.71, 0.44], // India
    [0.82, 0.36], // East Asia
    [0.86, 0.72], // Australia
  ];
  return Array.from({ length: count }, (_, i) => {
    const from = hubs[i % hubs.length];
    const to = hubs[(i * 3 + 2) % hubs.length];
    return {
      from,
      to,
      progress: (i / count) % 1,
      speed: 0.0014 + (i % 4) * 0.00035,
    };
  });
}

export default function NetworkBackground({ theme }) {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const ctx = canvas.getContext("2d");
    if (!ctx) return undefined;

    const prefersReduced =
      window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
    const nodes = createMeshNodes(42);
    const arcs = createArcs(7);

    let width = window.innerWidth;
    let height = window.innerHeight;
    let rafId = 0;
    let driftX = 0;
    let tick = 0;

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();
    window.addEventListener("resize", resize);

    const isLight = theme === "light";
    const dotRgb = isLight ? "30, 64, 175" : "56, 189, 248";
    const accentRgb = isLight ? "13, 148, 136" : "45, 212, 191";
    const lineRgb = isLight ? "37, 99, 235" : "96, 165, 250";

    const draw = () => {
      ctx.clearRect(0, 0, width, height);

      // Fit world map horizontally with generous margin and gentle horizontal drift
      const mapWidth = Math.max(width * 1.08, 980);
      const mapHeight = Math.min(height * 0.88, mapWidth * 0.5);
      const offsetY = (height - mapHeight) * 0.44;
      const maxConnect = Math.min(width, height) * 0.22;

      // 1. Subtle dotted global world map (slow continuous horizontal drift)
      for (let i = 0; i < MAP_DOTS.length; i += 1) {
        const dot = MAP_DOTS[i];
        const rawX = ((dot.nx * mapWidth + driftX) % mapWidth + mapWidth) % mapWidth;
        const x = rawX - (mapWidth - width) * 0.5;
        const y = offsetY + dot.ny * mapHeight;
        if (x < -10 || x > width + 10) continue;

        const pulse = 0.55 + 0.45 * Math.sin(tick * 0.022 + dot.phase);
        const alpha = (isLight ? 0.14 : 0.22) * pulse;
        ctx.fillStyle = `rgba(${dotRgb}, ${alpha.toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(x, y, dot.size, 0, Math.PI * 2);
        ctx.fill();
      }

      // 2. Drifting polygonal wireframe lines connecting floating network nodes
      for (let i = 0; i < nodes.length; i += 1) {
        const a = nodes[i];
        const ax = a.x * width;
        const ay = a.y * height;

        for (let j = i + 1; j < nodes.length; j += 1) {
          const b = nodes[j];
          const bx = b.x * width;
          const by = b.y * height;
          const dist = Math.hypot(ax - bx, ay - by);
          if (dist < maxConnect) {
            const strength = 1 - dist / maxConnect;
            const alpha = (isLight ? 0.11 : 0.17) * strength;
            ctx.strokeStyle = `rgba(${lineRgb}, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 0.85;
            ctx.beginPath();
            ctx.moveTo(ax, ay);
            ctx.lineTo(bx, by);
            ctx.stroke();
          }
        }

        const glow = 0.65 + 0.35 * Math.sin(tick * 0.03 + a.phase);
        ctx.fillStyle = `rgba(${accentRgb}, ${((isLight ? 0.26 : 0.42) * glow).toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(ax, ay, a.r, 0, Math.PI * 2);
        ctx.fill();

        if (!prefersReduced) {
          a.x += a.vx;
          a.y += a.vy;
          if (a.x < 0 || a.x > 1) a.vx *= -1;
          if (a.y < 0.04 || a.y > 0.96) a.vy *= -1;
        }
      }

      // 3. Curved global signal arcs with traveling packet dots
      for (let i = 0; i < arcs.length; i += 1) {
        const arc = arcs[i];
        const x1 = ((arc.from[0] * mapWidth + driftX) % mapWidth) - (mapWidth - width) * 0.5;
        const y1 = offsetY + arc.from[1] * mapHeight;
        const x2 = ((arc.to[0] * mapWidth + driftX) % mapWidth) - (mapWidth - width) * 0.5;
        const y2 = offsetY + arc.to[1] * mapHeight;
        if (Math.abs(x2 - x1) > mapWidth * 0.55) {
          if (!prefersReduced) arc.progress = (arc.progress + arc.speed) % 1;
          continue;
        }
        const cx = (x1 + x2) * 0.5;
        const cy = Math.min(y1, y2) - Math.min(110, Math.abs(x2 - x1) * 0.25);

        ctx.strokeStyle = `rgba(${accentRgb}, ${isLight ? 0.14 : 0.18})`;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.quadraticCurveTo(cx, cy, x2, y2);
        ctx.stroke();

        const t = arc.progress;
        const px = (1 - t) * (1 - t) * x1 + 2 * (1 - t) * t * cx + t * t * x2;
        const py = (1 - t) * (1 - t) * y1 + 2 * (1 - t) * t * cy + t * t * y2;
        ctx.fillStyle = `rgba(${accentRgb}, ${isLight ? 0.65 : 0.85})`;
        ctx.beginPath();
        ctx.arc(px, py, 2.3, 0, Math.PI * 2);
        ctx.fill();

        if (!prefersReduced) {
          arc.progress = (arc.progress + arc.speed) % 1;
        }
      }

      if (!prefersReduced) {
        driftX = (driftX + 0.18) % mapWidth;
        tick += 1;
        rafId = window.requestAnimationFrame(draw);
      }
    };

    draw();

    return () => {
      window.removeEventListener("resize", resize);
      window.cancelAnimationFrame(rafId);
    };
  }, [theme]);

  return <canvas ref={canvasRef} className="network-bg" aria-hidden="true" />;
}
