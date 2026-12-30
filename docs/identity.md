# AETHER XI — Visual identity

## Identity idea

AETHER XI is represented by a luminous core held within a distributed orbital field. The core is not a literal server or a claim of a centralized controller. It is a visual metaphor for intelligence emerging through connected, independently operating nodes.

The orbital paths represent transport, relationships, and multiple routes through a distributed system. Small points represent participating endpoints. Cyan communicates active exchange and clarity; violet marks alternate paths and uncertainty; deep navy provides the visual field.

## Signature mark

Primary asset: [`docs/assets/aether-mark.svg`](assets/aether-mark.svg)

- SVG, viewBox 128 × 128; scales without raster blur.
- Dark navy rounded-square field.
- Cyan-to-violet orbital paths, luminous cyan core, and three satellite points.
- Intended for favicon, compact app identity, repository artwork, and small brand placements.

Use the SVG directly where vector assets are supported. Do not recolor the core and orbit independently in a way that breaks contrast. Keep clear space around the mark approximately equal to the central core radius.

## Color tokens

| Token | Value | Role |
|---|---|---|
| Void | `#070B12` | Main background |
| Deep navy | `#0D1521` | Panels and surfaces |
| Cyan | `#73E4DF` | Primary identity accent |
| Blue | `#77B9FF` | Secondary signal accent |
| Violet | `#A99AFF` | Alternate path / secondary accent |
| Ink | `#EDF5FF` | Primary text |
| Muted | `#91A4BB` | Supporting text |

## Motion language

Motion should communicate continuous exchange, not spectacle:
- Orbital paths move at different speeds and directions.
- Signals pulse softly and travel along connections.
- Parallax is restrained and responds only to pointer/touch context where available.
- Animation pauses when not visible and honors `prefers-reduced-motion`.
- Avoid flashing, rapid strobing, aggressive camera movement, and constant high-intensity glow.

## Visual integrity

The identity animation is a decorative representation, not telemetry. It must never be labeled as a live network, real peer count, operational status, or evidence of node activity. Live operational views require authenticated data from actual nodes, with freshness and provenance displayed.

## Dimensional rendering

The landing-page field now attempts a native WebGL 2 renderer. It draws layered spherical node shells and a sparse connection graph with depth testing, perspective projection, additive light, and pointer-controlled camera orientation. If WebGL 2 is unavailable or shader initialization fails, the existing 2D canvas renderer remains available. The geometry is an identity animation, not live mesh telemetry.

A future WebGL/Three.js renderer can add volumetric light, physically coherent shading, and a camera with true depth buffering. Preserve the same silhouette and color language. Keep the current SVG emblem as a fallback for low-power devices, reduced-motion preferences, and unsupported graphics contexts. Do not make the 3D runtime a prerequisite for basic navigation or readable content.

## Accessibility and performance

- Maintain text contrast independently of decorative glow.
- Keep the signature mark decorative when adjacent to the visible AETHER XI wordmark; use an empty alt attribute in that case.
- Provide a meaningful accessible name when the mark is the only label.
- Honor reduced-motion preferences and avoid blocking page interaction while assets initialize.
- Keep the SVG self-contained and avoid external font or image dependencies.
