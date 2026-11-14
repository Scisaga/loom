# Embedded globe assets

The globe loads only same-origin, embedded assets. Browsers do not contact a map
CDN, geocoder or external tile service. Node positions come separately from the
authenticated geography API described in [Web projection](../../docs/clients/web-ui-projection.md#地理位置的只读来源).

- `static/earth-data.js`: Natural Earth **5.1.2**, 1:110m land, public domain.
  [Pinned GeoJSON](https://github.com/nvkelso/natural-earth-vector/blob/v5.1.2/geojson/ne_110m_land.geojson),
  [Natural Earth terms](https://www.naturalearthdata.com/about/terms-of-use/).
  Original SHA-256: `9e0729ee253ca7d7a5c4ae9395fb1902264c5377c52e224d13dd85010e2835d9`.
  Properties are removed; all 127 original land geometries remain. A fixed
  24,000-sample spherical Fibonacci substrate is masked against land, retaining
  6,925 samples. No network nodes or example city positions are embedded.
- `static/d3-7.9.0.min.js`: [D3 7.9.0](https://github.com/d3/d3/tree/v7.9.0),
  [upstream distribution](https://cdn.jsdelivr.net/npm/d3@7.9.0/dist/d3.min.js).
  Upstream SHA-256: `f2094bbf6141b359722c4fe454eb6c4b0f0e42cc10cc7af921fc158fceb86539`.
  The embedded copy prepends the complete upstream ISC permission notice, so
  distributed control binaries also carry it. License and copyright:
  [D3 license](third_party/d3-LICENSE).

Regenerate the geographic asset using `python3 scripts/build_earth_assets.py`.
For an offline rebuild, pass `--source` with the original downloaded GeoJSON;
the generator verifies the same pinned hash. The renderer reverses the source
ring winding only for D3's spherical convention; it does not redraw coastlines.
Test locations in Africa and Australia must be land, and the sampled Atlantic
and Pacific locations must be water.

The point footprint is a sphere-tangent ellipse: its radial axis scales with
view-facing depth, intensity follows depth to the power of 1.5, and a smoothstep
sprite softens its edge. The result is deterministic, scales with globe zoom,
and does not randomize sizes or run idle animation.
