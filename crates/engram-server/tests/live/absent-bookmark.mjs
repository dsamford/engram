// A live driver's bookmarks across a transaction bound to no graph, for
// `a_live_driver_keeps_its_bookmarks_through_a_transaction_bound_to_no_graph.rs`.
//
// A session bound to no graph, an administrator's, is handed no bookmark when
// it commits: the graph it holds is a tenant's, and a point of that graph
// would move with the tenant's commits. A driver keeps the bookmarks it holds
// when a COMMIT carries none. This runs the official JavaScript driver
// against a server over TLS, the server's certificate verified against the
// test authority by the driver's own custom-authority trust:
//
//   node absent-bookmark.mjs
//
// Environment:
//   ENGRAM_BOLT_ADDRESS       host:port of the server, the host its certificate's name
//   ENGRAM_TEST_CA            the authority the server's certificate verifies against, PEM
//   ENGRAM_WRITER             name:password of an account that writes the graph
//   ENGRAM_ADMINISTRATOR      name:password of an account bound to no graph
//   ENGRAM_TEST_NEO4J_DRIVER  optional: a directory whose node_modules holds neo4j-driver
//
// Writes one JSON line: the driver's version, the bookmarks the writer's
// commit left its session, those a writer's session started from them held
// after its own write, and the administrator's session's last bookmarks
// before and after its transaction.

import { createRequire } from "node:module";

const need = (k) => {
  const v = process.env[k];
  if (!v) throw new Error(`${k} is not set`);
  return v;
};
const require = createRequire(import.meta.url);
const where = process.env.ENGRAM_TEST_NEO4J_DRIVER;
const resolve = (m) => (where ? require.resolve(m, { paths: [where] }) : m);
const neo4j = require(resolve("neo4j-driver"));
const version = require(resolve("neo4j-driver/package.json")).version;

const url = `bolt://${need("ENGRAM_BOLT_ADDRESS")}`;
const config = {
  encrypted: "ENCRYPTION_ON",
  trust: "TRUST_CUSTOM_CA_SIGNED_CERTIFICATES",
  trustedCertificates: [need("ENGRAM_TEST_CA")],
  maxConnectionPoolSize: 1,
  connectionTimeout: 10000,
};
const account = (k) => {
  const [user, ...password] = need(k).split(":");
  return neo4j.auth.basic(user, password.join(":"));
};

// The writer's commit leaves its session a bookmark of the graph. The
// control: another of its sessions, started from that bookmark, commits a
// write and is handed a new one, which replaces the bookmark it started from.
const writer = neo4j.driver(url, account("ENGRAM_WRITER"), config);
let written;
let moved;
try {
  const session = writer.session();
  await session.executeWrite((tx) => tx.run("CREATE (:Kept {by: 'the writer'})"));
  written = session.lastBookmarks();
  await session.close();
  const control = writer.session({ bookmarks: written });
  const tx = await control.beginTransaction();
  await tx.run("CREATE (:Kept {by: 'the control'})");
  await tx.commit();
  moved = control.lastBookmarks();
  await control.close();
} finally {
  await writer.close();
}

// The administrator's session starts from that bookmark, and commits a
// transaction: one bound to no graph runs no statement on the graph it holds.
const administrator = neo4j.driver(url, account("ENGRAM_ADMINISTRATOR"), config);
let before;
let after;
try {
  const session = administrator.session({ bookmarks: written });
  before = session.lastBookmarks();
  const tx = await session.beginTransaction();
  await tx.commit();
  after = session.lastBookmarks();
  await session.close();
} finally {
  await administrator.close();
}

console.log(JSON.stringify({ version, written, moved, before, after }));
