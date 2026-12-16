import React, { useEffect, useRef } from 'react';

/** What the sky is doing: drifting while idle, warping while a link is being made, flowing once connected. */
export type CosmosMode = 'idle' | 'working' | 'on';

const speeds: Record<CosmosMode, number> = { idle: 0.00035, working: 0.012, on: 0.0016 };
interface Star { x: number; y: number; z: number; pz: number; hue: number; size: number }

/**
 * A field of stars flying out of the reactor at the centre of the home screen. Drawn on one
 * canvas behind everything; still under prefers-reduced-motion, and paused while the window is hidden.
 */
export function Cosmos({ mode }: { mode: CosmosMode }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const target = useRef(speeds[mode]);
  target.current = speeds[mode];
  useEffect(() => {
    const element = canvas.current; const ctx = element?.getContext('2d');
    if (!element || !ctx) return;
    const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
    const stars: Star[] = [];
    const spawn = (star: Star, far: boolean) => {
      star.x = (Math.random() - .5) * 2; star.y = (Math.random() - .5) * 2;
      star.z = far ? 1 : Math.random() * .95 + .05; star.pz = star.z;
      star.hue = Math.random() < .18 ? 40 : Math.random() < .5 ? 220 : 260; star.size = Math.random() * .9 + .35;
    };
    for (let i = 0; i < 340; i++) { const star = {} as Star; spawn(star, false); stars.push(star); }
    let width = 0, height = 0, ratio = 1, speed = target.current, frame = 0;
    const resize = () => {
      ratio = Math.min(2, devicePixelRatio || 1); width = innerWidth; height = innerHeight;
      element.width = width * ratio; element.height = height * ratio; ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    };
    // The vanishing point sits in the reactor while it is on screen, so warp lines come out of it.
    const focus = () => {
      const core = document.querySelector('.reactor')?.getBoundingClientRect();
      return core && core.width ? { x: core.left + core.width / 2, y: core.top + core.height / 2 } : { x: width / 2, y: height * .4 };
    };
    const draw = () => {
      speed += (target.current - speed) * .035;
      const { x: cx, y: cy } = focus(); const scale = Math.max(width, height) * .9;
      ctx.clearRect(0, 0, width, height);
      const warp = Math.min(1, speed / speeds.working);
      for (const star of stars) {
        star.pz = star.z; star.z -= speed;
        if (star.z <= .02) { spawn(star, true); continue; }
        const sx = cx + star.x / star.z * scale * .5, sy = cy + star.y / star.z * scale * .5;
        if (sx < -50 || sx > width + 50 || sy < -50 || sy > height + 50) { spawn(star, true); continue; }
        const px = cx + star.x / star.pz * scale * .5, py = cy + star.y / star.pz * scale * .5;
        const near = 1 - star.z; const alpha = Math.min(1, near * 1.4) * (.45 + .55 * star.size);
        const light = star.hue === 40 ? '92%' : '88%';
        ctx.strokeStyle = ctx.fillStyle = `hsla(${star.hue}, 90%, ${light}, ${alpha})`;
        const radius = star.size * (.35 + near * 1.5);
        if (warp > .08) {
          ctx.lineWidth = radius * 1.4; ctx.lineCap = 'round';
          ctx.beginPath(); ctx.moveTo(px - (sx - px) * warp * 6, py - (sy - py) * warp * 6); ctx.lineTo(sx, sy); ctx.stroke();
        } else { ctx.beginPath(); ctx.arc(sx, sy, radius, 0, Math.PI * 2); ctx.fill(); }
      }
      if (!still) frame = requestAnimationFrame(draw);
    };
    resize(); draw();
    addEventListener('resize', resize);
    return () => { cancelAnimationFrame(frame); removeEventListener('resize', resize); };
  }, []);
  return <div className={`cosmos ${mode}`} aria-hidden="true">
    <div className="nebula"/>
    <canvas ref={canvas}/>
    <div className="vignette"/>
  </div>;
}

/** Rings drawn around the connect button: a tick dial, two counter-rotating orbits and an energy arc. */
export function ReactorRings() {
  const ticks = Array.from({ length: 72 }, (_, i) => {
    const angle = i / 72 * Math.PI * 2, long = i % 6 === 0;
    const r1 = long ? 88 : 90, r2 = 94;
    return <line key={i} x1={100 + Math.cos(angle) * r1} y1={100 + Math.sin(angle) * r1} x2={100 + Math.cos(angle) * r2} y2={100 + Math.sin(angle) * r2} className={long ? 'long' : ''}/>;
  });
  return <svg className="reactor-rings" viewBox="0 0 200 200" aria-hidden="true">
    <defs>
      <linearGradient id="reactor-arc" x1="0" y1="0" x2="1" y2="1"><stop offset="0" className="arc-a"/><stop offset="1" className="arc-b"/></linearGradient>
    </defs>
    <g className="dial">{ticks}</g>
    <circle className="orbit outer" cx="100" cy="100" r="82"/>
    <circle className="orbit inner" cx="100" cy="100" r="75"/>
    <circle className="energy" cx="100" cy="100" r="82" pathLength="100"/>
    <g className="satellite"><circle cx="100" cy="18" r="2.6"/></g>
  </svg>;
}
