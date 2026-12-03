import type { Meta, StoryObj } from "@storybook/react-vite";

import "./components.css";
import { Highlight } from "./index";

const meta: Meta = { title: "Design system/Highlight", parameters: { layout: "padded" } };
export default meta;
type Story = StoryObj;

/** Fixture names; ranges are code points, as the search API returns them. */
export const Matches: Story = {
  render: () => (
    <p>
      <Highlight text="Priya Raman" ranges={[[0, 5]]} /> ·{" "}
      <Highlight text="praman@corp.example" ranges={[[0, 6]]} />
    </p>
  ),
};

export const CodePointsAndOverlaps: Story = {
  render: () => (
    <p>
      <Highlight
        text="😀 Zoë Ångström"
        ranges={[
          [2, 5],
          [4, 7],
          [99, 120],
        ]}
      />
    </p>
  ),
};

export const RtlAndMarkupText: Story = {
  render: () => (
    <div>
      <p dir="rtl">
        <Highlight text="محمد الأحمد" ranges={[[0, 4]]} />
      </p>
      <p>
        <Highlight text="<b>bold</b> user" ranges={[[0, 3]]} />
      </p>
    </div>
  ),
};
