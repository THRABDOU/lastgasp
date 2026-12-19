const { sin, cos, PI } = Math;
const dash = [3, 6];
const solid: number[] = [];
const glyphs = ".:+01";
const dust = Array.from({ length: 220 }, (_, i) => ({
  x: ((i * 137.51) % 540) - 270,
  y: (i * 81.37) % 420,
  phase: i * 1.71,
}));

export function draw(ctx: CanvasRenderingContext2D, states: string[], t: number, active: boolean) {
  const { width, height } = ctx.canvas;
  ctx.resetTransform();
  ctx.clearRect(0, 0, width, height);
  const scale = Math.min(width / 450, height / 420);
  ctx.translate(width / 2, 0);
  ctx.scale(scale, scale);
  ctx.font = "10px JetBrains Mono, monospace";
  ctx.fillStyle = "#eabaff";
  for (const p of dust) {
    ctx.globalAlpha = 0.32 + 0.22 * sin(p.phase + t);
    const y = p.y + 7 * sin(t * 0.45 + p.phase);
    if (p.phase % 5 < 1) ctx.fillText(glyphs[Math.floor(p.phase) % 5], p.x, y);
    else ctx.fillRect(p.x, y, 1.4, 1.4);
  }
  ctx.translate(25, 144 + 6 * sin(t));
  ctx.rotate(0.17 + 0.035 * cos(t));
  ctx.globalCompositeOperation = "lighter";
  const radius = 130 + 6 * sin(t);
  // Secondary strands trail the contraction of the bell.
  for (let i = 0; i < 42; i++) {
    const layer = i % 6;
    const state = states[layer];
    const unknown = !state || state === "unknown";
    const down = state === "down" || state === "broken";
    const primary = i < 6;
    const warn = state === "degraded" || state === "suspect";
    const origin = (layer - 2.5) * radius * 0.31;
    const length = (primary ? 245 + 11 * sin(layer * 2) : 143 + 90 * cos(i * 7.2) ** 2) - Math.abs(origin) * 0.34;
    ctx.beginPath();
    ctx.setLineDash(unknown ? dash : solid);
    for (let j = 0; j <= 80; j++) {
      const u = j / 80;
      const wave = u * 11 - t * 1.35 + layer * 0.72;
      const x =
        origin * (1 + 0.28 * u) +
        sin(wave) * (7 + 17 * u) +
        sin(i * 4) * (primary ? 0 : 10 + 20 * u) -
        u * u * 40 +
        9 * sin(6 * u - t);
      const y = u * length + 13;
      if (j === 0 || (down && j > 24 && j < 34)) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.strokeStyle = down ? "#ff426c" : warn ? "#e8bd65" : unknown ? "#aa85bf" : "#aa36ff";
    ctx.globalAlpha = (primary ? 0.92 : 0.19) * (unknown ? 0.45 : down ? 0.66 : warn ? 0.8 + 0.18 * sin(t * 3) : 1);
    ctx.lineWidth = primary ? 1.65 : 0.82;
    ctx.stroke();
    if (primary && !unknown) {
      ctx.globalAlpha *= 0.19;
      ctx.lineWidth = 5;
      ctx.stroke();
    }
  }
  ctx.setLineDash(solid);
  // Folded oral arms, built from nested, phase-shifted contours.
  for (let i = 0; i < 52; i++) {
    ctx.beginPath();
    for (let j = 0; j < 150; j++) {
      const a = j * 0.103 - t + i * 0.038;
      const x = (i - 26) * 1.38 + sin(a) * 14 + sin(a * 3) * 4 + sin(i * 0.38 + j * 0.032) * 9;
      ctx.lineTo(x, j * (0.88 + 0.24 * cos(i * 0.36)) + 7 * sin(a * 2));
    }
    ctx.lineWidth = 0.65;
    ctx.strokeStyle = "#ae36ff";
    ctx.globalAlpha = 0.18;
    ctx.stroke();
  }
  const glow = ctx.createRadialGradient(-18, -48, 3, 0, -42, 143);
  glow.addColorStop(0, "#ffc6ff");
  glow.addColorStop(0.23, "#b42aff");
  glow.addColorStop(0.63, "#5200dc");
  glow.addColorStop(1, "#b336ff22");
  ctx.globalAlpha = active ? 0.68 : 0.25;
  ctx.fillStyle = glow;
  ctx.beginPath();
  ctx.ellipse(0, 0, radius, 107, 0, PI, 2 * PI);
  ctx.ellipse(0, 0, radius, 27, 0, 0, PI);
  ctx.fill();
  // Project meridians onto a translucent hemisphere, then scallop the skirt.
  for (let i = 0; i < 112; i++) {
    const a = (i * PI) / 56;
    ctx.beginPath();
    for (let j = 0; j <= 32; j++) {
      const b = (j * PI) / 64;
      const longitude = a + 0.13 * sin(4 * b + t) * sin(b * 2);
      const x = radius * sin(b) * cos(longitude);
      const y = -107 * cos(b) + (27 * sin(a) + 5 * sin(12 * a + t)) * sin(b) ** 3;
      ctx.lineTo(x, y);
    }
    ctx.strokeStyle = i % 7 ? "#a843ff" : "#ffc7ff";
    ctx.globalAlpha = (i % 7 ? 0.21 : 0.66) * (active ? 1 : 0.46);
    ctx.lineWidth = i % 7 ? 0.62 : 1.1;
    ctx.stroke();
  }
  ctx.fillStyle = "#fbbaff";
  for (const p of dust) {
    const a = p.phase;
    const b = ((p.y / 420) * PI) / 2;
    ctx.globalAlpha = 0.4 + 0.29 * sin(t + a);
    ctx.fillRect(radius * sin(b) * cos(a), -107 * cos(b) + 22 * sin(a) * sin(b), 1.6, 1.6);
  }
  for (let i = 0; i < 14; i++) {
    ctx.beginPath();
    for (let j = 0; j <= 240; j++) {
      const a = (j * PI) / 120;
      ctx.lineTo((radius - i * 0.48) * cos(a), 27 * sin(a) + 5 * sin(12 * a + t + i * 0.25) - i * 0.8);
    }
    ctx.globalAlpha = i === 0 ? 0.94 : 0.16;
    ctx.strokeStyle = i === 0 ? "#ffccff" : "#a325ff";
    ctx.lineWidth = i === 0 ? 1.6 : 0.95;
    ctx.stroke();
  }
  ctx.beginPath();
  ctx.ellipse(0, 0, radius, 107, 0, PI, 2 * PI);
  ctx.strokeStyle = "#efafff";
  ctx.globalAlpha = 0.86;
  ctx.stroke();
  ctx.globalCompositeOperation = "source-over";
}
