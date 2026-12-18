/** Shared stroke icons (Lucide-style) used across LightHouse UI */
export const icons = {
  dashboard: [
    { tag: "rect", attrs: { x: 3, y: 3, width: 7, height: 7 } },
    { tag: "rect", attrs: { x: 14, y: 3, width: 7, height: 7 } },
    { tag: "rect", attrs: { x: 14, y: 14, width: 7, height: 7 } },
    { tag: "rect", attrs: { x: 3, y: 14, width: 7, height: 7 } },
  ],
  containers: [
    {
      tag: "path",
      attrs: {
        d: "M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z",
      },
    },
  ],
  logs: [
    { tag: "path", attrs: { d: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" } },
    { tag: "polyline", attrs: { points: "14 2 14 8 20 8" } },
    { tag: "line", attrs: { x1: 16, y1: 13, x2: 8, y2: 13 } },
    { tag: "line", attrs: { x1: 16, y1: 17, x2: 8, y2: 17 } },
    { tag: "polyline", attrs: { points: "10 9 9 9 8 9" } },
  ],
  activity: [{ tag: "path", attrs: { d: "M22 12h-4l-3 9L9 3l-3 9H2" } }],
  users: [
    { tag: "path", attrs: { d: "M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2" } },
    { tag: "circle", attrs: { cx: 9, cy: 7, r: 4 } },
    { tag: "path", attrs: { d: "M23 21v-2a4 4 0 0 0-3-3.87" } },
    { tag: "path", attrs: { d: "M16 3.13a4 4 0 0 1 0 7.75" } },
  ],
  shield: [
    { tag: "path", attrs: { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" } },
  ],
  settings: [
    { tag: "circle", attrs: { cx: 12, cy: 12, r: 3 } },
    {
      tag: "path",
      attrs: {
        d: "M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z",
      },
    },
  ],
  play: [{ tag: "polygon", attrs: { points: "5 3 19 12 5 21 5 3" } }],
  stop: [
    {
      tag: "rect",
      attrs: { x: 6, y: 6, width: 12, height: 12, fill: "currentColor", stroke: "currentColor" },
    },
  ],
  stopOutline: [{ tag: "rect", attrs: { x: 7, y: 7, width: 10, height: 10, rx: 1 } }],
  refresh: [
    { tag: "polyline", attrs: { points: "23 4 23 10 17 10" } },
    { tag: "path", attrs: { d: "M20.49 15a9 9 0 1 1-2.12-9.36L23 10" } },
  ],
  search: [
    { tag: "circle", attrs: { cx: 11, cy: 11, r: 8 } },
    { tag: "line", attrs: { x1: 21, y1: 21, x2: 16.65, y2: 16.65 } },
  ],
  server: [
    { tag: "rect", attrs: { x: 2, y: 2, width: 20, height: 8, rx: 2, ry: 2 } },
    { tag: "rect", attrs: { x: 2, y: 14, width: 20, height: 8, rx: 2, ry: 2 } },
    { tag: "line", attrs: { x1: 6, y1: 6, x2: 6.01, y2: 6 } },
    { tag: "line", attrs: { x1: 6, y1: 18, x2: 6.01, y2: 18 } },
  ],
  bell: [
    { tag: "path", attrs: { d: "M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" } },
    { tag: "path", attrs: { d: "M13.73 21a2 2 0 0 1-3.46 0" } },
  ],
  checkCircle: [
    { tag: "path", attrs: { d: "M22 11.08V12a10 10 0 1 1-5.93-9.14" } },
    { tag: "polyline", attrs: { points: "22 4 12 14.01 9 11.01" } },
  ],
  info: [
    { tag: "circle", attrs: { cx: 12, cy: 12, r: 10 } },
    { tag: "line", attrs: { x1: 12, y1: 16, x2: 12, y2: 12 } },
    { tag: "line", attrs: { x1: 12, y1: 8, x2: 12.01, y2: 8 } },
  ],
  alert: [
    { tag: "path", attrs: { d: "M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" } },
    { tag: "line", attrs: { x1: 12, y1: 9, x2: 12, y2: 13 } },
    { tag: "line", attrs: { x1: 12, y1: 17, x2: 12.01, y2: 17 } },
  ],
  box: [
    { tag: "path", attrs: { d: "M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z" } },
  ],
  user: [
    { tag: "path", attrs: { d: "M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" } },
    { tag: "circle", attrs: { cx: 12, cy: 7, r: 4 } },
  ],
  plus: [
    { tag: "line", attrs: { x1: 12, y1: 5, x2: 12, y2: 19 } },
    { tag: "line", attrs: { x1: 5, y1: 12, x2: 19, y2: 12 } },
  ],
  lock: [
    { tag: "rect", attrs: { x: 3, y: 11, width: 18, height: 11, rx: 2, ry: 2 } },
    { tag: "path", attrs: { d: "M7 11V7a5 5 0 0 1 10 0v4" } },
  ],
  terminal: [
    { tag: "path", attrs: { d: "M12 19h8" } },
    { tag: "path", attrs: { d: "m4 17 6-6-6-6" } },
    { tag: "path", attrs: { d: "M3 7v10a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2z" } },
  ],
  logsBubble: [
    { tag: "line", attrs: { x1: 8, y1: 6, x2: 21, y2: 6 } },
    { tag: "line", attrs: { x1: 8, y1: 12, x2: 21, y2: 12 } },
    { tag: "line", attrs: { x1: 8, y1: 18, x2: 21, y2: 18 } },
    { tag: "line", attrs: { x1: 3, y1: 6, x2: 3.01, y2: 6 } },
    { tag: "line", attrs: { x1: 3, y1: 12, x2: 3.01, y2: 12 } },
    { tag: "line", attrs: { x1: 3, y1: 18, x2: 3.01, y2: 18 } },
  ],
  copy: [
    { tag: "rect", attrs: { x: 9, y: 9, width: 13, height: 13, rx: 2 } },
    { tag: "path", attrs: { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" } },
  ],
  chevronLeft: [{ tag: "polyline", attrs: { points: "15 18 9 12 15 6" } }],
  trash: [
    { tag: "polyline", attrs: { points: "3 6 5 6 21 6" } },
    { tag: "path", attrs: { d: "M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" } },
  ],
  external: [
    { tag: "path", attrs: { d: "M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" } },
    { tag: "polyline", attrs: { points: "15 3 21 3 21 9" } },
    { tag: "line", attrs: { x1: 10, y1: 14, x2: 21, y2: 3 } },
  ],
  database: [
    { tag: "ellipse", attrs: { cx: 12, cy: 5, rx: 9, ry: 3 } },
    { tag: "path", attrs: { d: "M21 12c0 1.66-4 3-9 3s-9-1.34-9-3" } },
    { tag: "path", attrs: { d: "M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5" } },
  ],
  stethoscope: [
    { tag: "path", attrs: { d: "M4.8 2.3A.3.3 0 1 0 5 2H4a2 2 0 0 0-2 2v5a6 6 0 0 0 6 6v0a6 6 0 0 0 6-6V4a2 2 0 0 0-2-2h-1a.2.2 0 1 0 .3.3" } },
    { tag: "path", attrs: { d: "M8 15v1a6 6 0 0 0 6 6v0a6 6 0 0 0 6-6v-4" } },
    { tag: "circle", attrs: { cx: 20, cy: 10, r: 2 } },
  ],
  grid: [
    { tag: "rect", attrs: { x: 3, y: 3, width: 7, height: 7 } },
    { tag: "rect", attrs: { x: 14, y: 3, width: 7, height: 7 } },
    { tag: "rect", attrs: { x: 14, y: 14, width: 7, height: 7 } },
    { tag: "rect", attrs: { x: 3, y: 14, width: 7, height: 7 } },
  ],
  "share-2": [
    { tag: "circle", attrs: { cx: 18, cy: 5, r: 3 } },
    { tag: "circle", attrs: { cx: 6, cy: 12, r: 3 } },
    { tag: "circle", attrs: { cx: 18, cy: 19, r: 3 } },
    { tag: "line", attrs: { x1: 8.59, y1: 13.51, x2: 15.42, y2: 17.49 } },
    { tag: "line", attrs: { x1: 15.41, y1: 6.51, x2: 8.59, y2: 10.49 } },
  ],
  "file-text": [
    { tag: "path", attrs: { d: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" } },
    { tag: "polyline", attrs: { points: "14 2 14 8 20 8" } },
    { tag: "line", attrs: { x1: 16, y1: 13, x2: 8, y2: 13 } },
    { tag: "line", attrs: { x1: 16, y1: 17, x2: 8, y2: 17 } },
  ],
  phone: [
    { tag: "path", attrs: { d: "M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.127.96.361 1.903.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.907.339 1.85.573 2.81.7A2 2 0 0 1 22 16.92z" } },
  ],
  bot: [
    { tag: "rect", attrs: { x: 3, y: 11, width: 18, height: 10, rx: 2 } },
    { tag: "circle", attrs: { cx: 12, cy: 5, r: 2 } },
    { tag: "path", attrs: { d: "M12 7v4" } },
    { tag: "line", attrs: { x1: 8, y1: 16, x2: 8, y2: 16 } },
    { tag: "line", attrs: { x1: 16, y1: 16, x2: 16, y2: 16 } },
  ],
  clock: [
    { tag: "circle", attrs: { cx: 12, cy: 12, r: 10 } },
    { tag: "polyline", attrs: { points: "12 6 12 12 16 14" } },
  ],
  gauge: [
    { tag: "path", attrs: { d: "m12 14 4-4" } },
    { tag: "path", attrs: { d: "M3.34 19a10 10 0 1 1 17.32 0" } },
  ],
};
