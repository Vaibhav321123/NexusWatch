import fs from 'fs';
import { createRequire } from 'module'; const require = createRequire(import.meta.url);
import { feature } from 'topojson-client'; import { presimplify, simplify, quantile } from 'topojson-simplify';
import * as d3 from 'd3-geo'; import countries from 'i18n-iso-countries';
const topo0 = JSON.parse(fs.readFileSync('node_modules/world-atlas/countries-50m.json'));
const pre = presimplify(topo0), minW = quantile(pre, Number(process.argv[2] || 0.12)), topo = simplify(pre, minW);
const fc = feature(topo, topo.objects.countries), feats = fc.features.filter(f => f.id !== '010'); // no Antarctica
const proj = d3.geoNaturalEarth1().fitExtent([[4, 4], [996, 496]], { type: 'FeatureCollection', features: feats }), path = d3.geoPath(proj).digits(1);
const out = [];
for (const f of feats) {
  const iso = f.id ? countries.numericToAlpha2(String(f.id).padStart(3, '0')) : null;
  const name = (iso && countries.getName(iso, 'en')) || f.properties.name;
  let g = f; if (f.geometry.type === 'MultiPolygon') { let best = null, ba = -1; for (const c of f.geometry.coordinates) { const a = d3.geoArea({ type: 'Polygon', coordinates: c }); if (a > ba) { ba = a; best = c; } } g = { type: 'Polygon', coordinates: best }; }
  const [x, y] = path.centroid(g); const d = path(f); if (!d) continue;
  out.push({ i: iso, n: name, d, x: +x.toFixed(1), y: +y.toFixed(1) });
}
const json = JSON.stringify(out); fs.writeFileSync('world.json', json);
console.log('countries', out.length, 'with code', out.filter(o => o.i).length, 'bytes', json.length, 'SG', !!out.find(o => o.i === 'SG'), 'HK', !!out.find(o => o.i === 'HK'), 'IN', !!out.find(o => o.i === 'IN'));
