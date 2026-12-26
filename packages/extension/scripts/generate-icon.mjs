import * as fs from "node:fs";
import * as path from "node:path";
import * as zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WIDTH = 128;
const HEIGHT = 128;

// Standard IEEE 802.3 CRC-32 table
const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n += 1) {
  let c = n;
  for (let k = 0; k < 8; k += 1) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[n] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makeChunk(type, data) {
  const typeBuf = Buffer.from(type, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  const combined = Buffer.concat([typeBuf, data]);
  crcBuf.writeUInt32BE(crc32(combined), 0);
  return Buffer.concat([lenBuf, combined, crcBuf]);
}

function clamp(v, min, max) {
  return Math.max(min, Math.min(max, v));
}

function smoothstep(edge0, edge1, x) {
  const t = clamp((x - edge0) / (edge1 - edge0), 0, 1);
  return t * t * (3 - 2 * t);
}

function distToSegment(px, py, ax, ay, bx, by) {
  const vx = bx - ax;
  const vy = by - ay;
  const wx = px - ax;
  const wy = py - ay;
  const len2 = vx * vx + vy * vy;
  const t = len2 === 0 ? 0 : clamp((wx * vx + wy * vy) / len2, 0, 1);
  const dx = px - (ax + t * vx);
  const dy = py - (ay + t * vy);
  return Math.hypot(dx, dy);
}

function roundedRectSdf(px, py, cx, cy, halfW, halfH, radius) {
  const qx = Math.abs(px - cx) - (halfW - radius);
  const qy = Math.abs(py - cy) - (halfH - radius);
  return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - radius;
}

function blendPixel(buf, idx, r, g, b, a) {
  const srcA = clamp(a, 0, 1);
  if (srcA <= 0) return;
  const dstA = buf[idx + 3] / 255;
  const outA = srcA + dstA * (1 - srcA);
  if (outA <= 0) return;
  buf[idx] = Math.round((r * srcA + buf[idx] * dstA * (1 - srcA)) / outA);
  buf[idx + 1] = Math.round((g * srcA + buf[idx + 1] * dstA * (1 - srcA)) / outA);
  buf[idx + 2] = Math.round((b * srcA + buf[idx + 2] * dstA * (1 - srcA)) / outA);
  buf[idx + 3] = Math.round(outA * 255);
}

function renderIcon() {
  const pixels = Buffer.alloc(WIDTH * HEIGHT * 4, 0);

  for (let y = 0; y < HEIGHT; y += 1) {
    for (let x = 0; x < WIDTH; x += 1) {
      const idx = (y * WIDTH + x) * 4;
      const px = x + 0.5;
      const py = y + 0.5;

      // Squircle container
      const sdf = roundedRectSdf(px, py, 64, 64, 58, 58, 24);
      const bgAlpha = 1 - smoothstep(-0.75, 0.75, sdf);
      if (bgAlpha <= 0) continue;

      // Deep slate-indigo gradient
      const gx = x / WIDTH;
      const gy = y / HEIGHT;
      const glow = Math.exp(-((px - 88) ** 2 + (py - 38) ** 2) / 2400);
      const bgR = clamp(15 + gx * 12 + glow * 10, 0, 255);
      const bgG = clamp(23 + gy * 18 + glow * 45, 0, 255);
      const bgB = clamp(42 + (1 - gx) * 26 + glow * 55, 0, 255);
      blendPixel(pixels, idx, bgR, bgG, bgB, bgAlpha);

      // Subtle luminous border
      const borderDist = Math.abs(sdf + 2.2);
      const borderAlpha = (1 - smoothstep(0.5, 2.0, borderDist)) * bgAlpha * 0.85;
      if (borderAlpha > 0) {
        const br = 56 + gx * 20;
        const bg = 189 + gy * 35;
        const bb = 248 - gy * 40;
        blendPixel(pixels, idx, br, bg, bb, borderAlpha);
      }

      // Left motif: bold API Request chevron ">"
      const d1 = distToSegment(px, py, 30, 42, 54, 64);
      const d2 = distToSegment(px, py, 54, 64, 30, 86);
      const chevDist = Math.min(d1, d2);
      const chevAlpha = 1 - smoothstep(4.2, 5.6, chevDist);
      if (chevAlpha > 0) {
        blendPixel(pixels, idx, 52, 211, 153, chevAlpha); // Emerald-400
      }

      // Right motif: MCP protocol node-graph (3 connected nodes)
      const n1 = [76, 44];
      const n2 = [98, 64];
      const n3 = [76, 84];
      const edge1 = distToSegment(px, py, n1[0], n1[1], n2[0], n2[1]);
      const edge2 = distToSegment(px, py, n3[0], n3[1], n2[0], n2[1]);
      const edge3 = distToSegment(px, py, n1[0], n1[1], n3[0], n3[1]);
      const edgeDist = Math.min(edge1, edge2, edge3);
      const edgeAlpha = 1 - smoothstep(2.4, 3.6, edgeDist);
      if (edgeAlpha > 0) {
        blendPixel(pixels, idx, 56, 189, 248, edgeAlpha * 0.9); // Sky-400
      }

      // Nodes
      const nodes = [
        { x: n1[0], y: n1[1], r: 8.5, color: [56, 189, 248] },
        { x: n2[0], y: n2[1], r: 9.5, color: [52, 211, 153] },
        { x: n3[0], y: n3[1], r: 8.5, color: [129, 140, 248] }
      ];
      for (const node of nodes) {
        const nd = Math.hypot(px - node.x, py - node.y);
        const outerA = 1 - smoothstep(node.r - 0.8, node.r + 0.8, nd);
        if (outerA > 0) {
          blendPixel(pixels, idx, node.color[0], node.color[1], node.color[2], outerA);
        }
        const innerA = 1 - smoothstep(node.r - 4.4, node.r - 3.2, nd);
        if (innerA > 0) {
          blendPixel(pixels, idx, 15, 23, 42, innerA);
        }
      }
    }
  }

  // Build PNG scanlines (filter byte 0 per row)
  const stride = WIDTH * 4;
  const raw = Buffer.alloc((stride + 1) * HEIGHT);
  for (let y = 0; y < HEIGHT; y += 1) {
    const rowStart = y * (stride + 1);
    raw[rowStart] = 0;
    pixels.copy(raw, rowStart + 1, y * stride, (y + 1) * stride);
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(WIDTH, 0);
  ihdr.writeUInt32BE(HEIGHT, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const idat = zlib.deflateSync(raw, { level: 9 });

  return Buffer.concat([
    signature,
    makeChunk("IHDR", ihdr),
    makeChunk("IDAT", idat),
    makeChunk("IEND", Buffer.alloc(0))
  ]);
}

const outPath = path.resolve(__dirname, "../media/icon.png");
fs.mkdirSync(path.dirname(outPath), { recursive: true });
const png = renderIcon();
fs.writeFileSync(outPath, png);
console.log(`Generated ${WIDTH}x${HEIGHT} PNG icon (${png.length} bytes) -> ${outPath}`);
