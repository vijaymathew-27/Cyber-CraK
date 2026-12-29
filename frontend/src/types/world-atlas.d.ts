declare module "world-atlas/countries-110m.json" {
  const topology: {
    type: "Topology";
    objects: {
      countries: {
        type: "GeometryCollection";
        geometries: Array<{
          type: string;
          id?: string | number;
          properties?: { name?: string };
        }>;
      };
      land: {
        type: "GeometryCollection";
        geometries: Array<unknown>;
      };
    };
    arcs: Array<Array<[number, number]>>;
    transform?: {
      scale: [number, number];
      translate: [number, number];
    };
  };
  export default topology;
}

declare module "topojson-client" {
  export function feature(topology: unknown, object: unknown): {
    type: "FeatureCollection";
    features: Array<{
      type: "Feature";
      id?: string | number;
      properties?: Record<string, unknown>;
      geometry: {
        type: "Polygon" | "MultiPolygon" | "LineString" | "MultiLineString";
        coordinates: unknown;
      };
    }>;
  };
  export function mesh(
    topology: unknown,
    object?: unknown,
    filter?: (a: unknown, b: unknown) => boolean,
  ): {
    type: "MultiLineString";
    coordinates: number[][][];
  };
}
