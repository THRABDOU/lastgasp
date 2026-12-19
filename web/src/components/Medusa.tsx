import { useEffect, useRef, useState } from "react";
import fallback from "../medusa.svg";
import { LAYERS } from "../api";

import { draw } from "./medusaRenderer";

export default function Medusa({
  states,
  active,
  frozen = false,
}: {
  states: string[];
  active: boolean;
  frozen?: boolean;
}) {
  const ref = useRef<HTMLCanvasElement>(null);
  const [paused, setPaused] = useState(false);
  const [unsupported, setUnsupported] = useState(false);
  const signature = states.join(",");
  useEffect(() => {
    const canvas = ref.current;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) {
      setUnsupported(true);
      return;
    }
    const layers = signature.split(",");
    return observeMedusa(canvas, ctx, layers, active, paused, frozen);
  }, [signature, active, frozen, paused]);
  return (
    <div className={"specimen" + (active ? "" : " dim")}>
      {unsupported ? (
        <img src={fallback} alt="MEDUSA illustration" />
      ) : (
        <canvas ref={ref} role="img" aria-label={LAYERS.map((name, i) => name + " " + states[i]).join(", ")} />
      )}
      <span>MEDUSA / {frozen ? "REPLAY" : active ? "LIVE" : "OFFLINE"}</span>
      {!frozen && active && !unsupported && (
        <button className="motion" onClick={() => setPaused(!paused)}>
          {paused ? "Play" : "Pause"} motion
        </button>
      )}
    </div>
  );
}

export function observeMedusa(
  canvas: HTMLCanvasElement,
  ctx: CanvasRenderingContext2D,
  layers: string[],
  active: boolean,
  paused: boolean,
  frozen: boolean,
) {
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  let visible = false;
  let frame = 0;
  let last = -Infinity;
  const tick = (now: number) => {
    if (now - last >= (innerWidth < 800 || navigator.hardwareConcurrency <= 4 ? 32 : 15)) {
      draw(ctx, layers, frozen || reduced.matches || !active ? 0 : now / 900, active);
      last = now;
    }
    if (!paused && !frozen && active && !reduced.matches) frame = requestAnimationFrame(tick);
  };
  const sync = () => {
    cancelAnimationFrame(frame);
    if (!visible || document.hidden) return;
    const ratio = Math.min(devicePixelRatio, 2);
    canvas.width = canvas.clientWidth * ratio;
    canvas.height = canvas.clientHeight * ratio;
    last = -Infinity;
    tick(performance.now());
  };
  const intersection = new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    sync();
  });
  const size = new ResizeObserver(sync);
  intersection.observe(canvas);
  size.observe(canvas);
  document.addEventListener("visibilitychange", sync);
  reduced.addEventListener("change", sync);
  return () => {
    cancelAnimationFrame(frame);
    size.disconnect();
    intersection.disconnect();
    document.removeEventListener("visibilitychange", sync);
    reduced.removeEventListener("change", sync);
  };
}
