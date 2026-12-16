import React, { useEffect, useRef } from 'react';

/** What the light is doing: resting, gathering while a link is being made, or flowing once connected. */
export type CosmosMode = 'idle' | 'working' | 'on';

interface Mote { x: number; y: number; z: number; vx: number; vy: number; phase: number }

/**
 * Dust in a beam of light: a few dozen motes drifting slowly upward. While a link is being made
 * they are drawn towards the eclipse; once it is up they take on its cold light. Still under
 * prefers-reduced-motion; requestAnimationFrame pauses by itself while the window is hidden.
 */
export function Cosmos({ mode }: { mode: CosmosMode }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const current = useRef(mode);
  current.current = mode;
  useEffect(() => {
    const element = canvas.current; const ctx = element?.getContext('2d');
    if (!element || !ctx) return;
    const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
    let width = 0, height = 0, frame = 0, glow = 0, pull = 0;
    const motes: Mote[] = [];
    const place = (mote: Mote, anywhere: boolean) => {
      mote.x = Math.random() * width; mote.y = anywhere ? Math.random() * height : height + 10;
      mote.z = Math.random() * .8 + .2; mote.vx = (Math.random() - .5) * .08; mote.vy = -(Math.random() * .12 + .04); mote.phase = Math.random() * Math.PI * 2;
    };
    const resize = () => {
      const ratio = Math.min(2, devicePixelRatio || 1); width = innerWidth; height = innerHeight;
      element.width = width * ratio; element.height = height * ratio; ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    };
    resize();
    for (let i = 0; i < 44; i++) { const mote = {} as Mote; place(mote, true); motes.push(mote); }
    const draw = (time: number) => {
      glow += ((current.current === 'on' ? 1 : 0) - glow) * .02;
      pull += ((current.current === 'working' ? 1 : 0) - pull) * .04;
      const core = document.querySelector('.eclipse')?.getBoundingClientRect();
      const cx = core && core.width ? core.left + core.width / 2 : width / 2, cy = core && core.width ? core.top + core.height / 2 : height * .35;
      ctx.clearRect(0, 0, width, height);
      for (const mote of motes) {
        const dx = cx - mote.x, dy = cy - mote.y, distance = Math.hypot(dx, dy) || 1;
        mote.x += mote.vx * mote.z * 4 + dx / distance * pull * 1.4 * mote.z;
        mote.y += mote.vy * mote.z * 4 + dy / distance * pull * 1.4 * mote.z;
        if (mote.y < -10 || mote.x < -10 || mote.x > width + 10 || pull > .2 && distance < 70) place(mote, false);
        const twinkle = .55 + .45 * Math.sin(time / 1400 + mote.phase);
        const alpha = (.06 + .3 * mote.z) * twinkle * (1 + glow * .6);
        const r = 200 + 30 * glow, g = 210 + 20 * glow;
        ctx.fillStyle = `rgba(${r}, ${g}, 255, ${Math.min(1, alpha)})`;
        ctx.beginPath(); ctx.arc(mote.x, mote.y, .5 + mote.z * 1.1, 0, Math.PI * 2); ctx.fill();
      }
      if (!still) frame = requestAnimationFrame(draw);
    };
    frame = requestAnimationFrame(draw);
    addEventListener('resize', resize);
    return () => { cancelAnimationFrame(frame); removeEventListener('resize', resize); };
  }, []);
  return <div className={`cosmos ${mode}`} aria-hidden="true">
    <div className="beam"/>
    <canvas ref={canvas}/>
  </div>;
}

/** The light around the eclipse: a rim of corona, its bloom, and the bright point of the diamond ring. */
export function Corona() {
  return <><span className="bloom" aria-hidden="true"/><span className="corona" aria-hidden="true"/><span className="flare" aria-hidden="true"/></>;
}
