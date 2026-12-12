import { expect, test } from "bun:test";
import { checkConvention } from "./convention.ts";

const valid = `create table widgets (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  updated_at timestamptz,
  status text not null check (status in ('new', 'done')),
  parent_id bigint references parents(id),
  enabled boolean not null,
  metadata jsonb,
  constraint widgets_status_key unique (status)
);
create index widgets_created_at_idx on widgets (created_at);`;

test("the convention accepts a well-formed migration", () => {
  expect(checkConvention(valid)).toEqual([]);
  expect(checkConvention(`${valid}\ncreate unique index widgets_status_key on widgets (status);`)).toEqual([]);
});

test("the convention rejects each naming and type violation", () => {
  const bad = [
    valid.replace("widgets (", "widget ("),
    valid.replace("enabled boolean", "Enabled boolean"),
    valid.replace("bigint generated always as identity", "serial"),
    valid.replace("created_at timestamptz", "created_at timestamp"),
    valid.replace("updated_at timestamptz", "updated_at text"),
    valid.replace("metadata jsonb", "metadata json"),
    valid.replace("enabled boolean", "enabled integer"),
    valid.replace("status text not null check (status in ('new', 'done'))", "status text not null"),
    valid.replace("parent_id bigint references parents(id)", "parent_id bigint"),
    valid.replace("parent_id bigint references parents(id)", "parent_id bigint references widgets(id)"),
    valid.replace("constraint widgets_status_key", "constraint wrong"),
    valid.replace("constraint widgets_status_key unique (status)", "unique (status)"),
    valid.replace("widgets_created_at_idx", "wrong_idx"),
    `${valid}\ncreate unique index widgets_status_idx on widgets (status);`,
    valid.replace("  created_at timestamptz not null default now(),\n", ""),
    `create type state as enum ('a','b'); ${valid}`,
  ];
  for (const sql of bad) expect(checkConvention(sql).length).toBeGreaterThan(0);
});

test("a kind column holding an open label needs no closed list", () => {
  expect(
    checkConvention(valid.replace("enabled boolean not null,", "enabled boolean not null,\n  kind text not null,")),
  ).toEqual([]);
});
