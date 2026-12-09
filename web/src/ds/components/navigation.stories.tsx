import type { Meta, StoryObj } from "@storybook/react-vite";
import { useState } from "react";

import "./components.css";
import { Breadcrumb, Tabs } from "./index";

/** Fixture text only; real screens pass their own. */
const meta: Meta = { title: "Design system/Navigation", parameters: { layout: "padded" } };
export default meta;
type Story = StoryObj;

export const TabBar: Story = {
  render: () => {
    const [value, setValue] = useState("overview");
    return (
      <Tabs
        label="Sample object"
        value={value}
        onChange={setValue}
        tabs={[
          { id: "overview", label: "Overview", panel: <p>Overview panel</p> },
          { id: "attributes", label: "Attributes", panel: <p>Attributes panel</p> },
        ]}
      />
    );
  },
};

export const Trail: Story = {
  render: () => (
    <Breadcrumb
      label="Breadcrumb"
      items={[
        { label: "Directory", to: "/directory/users" },
        { label: "Users", to: "/directory/users" },
        { label: "Sample" },
      ]}
    />
  ),
};
