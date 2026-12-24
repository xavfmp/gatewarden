/** Petite courbe : échelle propre à ses valeurs, jamais rognée. */
import { cleanup, render } from "@testing-library/svelte";
import { afterEach, expect, it } from "vitest";
import Spark from "./Spark.svelte";

afterEach(cleanup);

/** Hauteurs tracées, de la première valeur à la dernière. */
const heights = (values: number[]) => render(Spark, { values }).container.querySelector("polyline")!.getAttribute("points")!.split(" ").map((p) => Number(p.split(",")[1]));

it("remplit sa hauteur même pour des parts inférieures à un", () => {
  expect(heights([0, 0.004, 0.008])).toEqual([24, 14, 4]);
});
it("reste au plancher quand tout est nul", () => {
  expect(heights([0, 0])).toEqual([24, 24]);
});
it("se réduit en entier quand la place manque", () => {
  expect(render(Spark, { values: [1, 2] }).container.querySelector("svg")!.getAttribute("viewBox")).toBe("0 0 100 28");
});
