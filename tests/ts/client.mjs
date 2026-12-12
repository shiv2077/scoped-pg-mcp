// Connects the official TypeScript SDK to the command in argv and prints the
// protocol version it negotiated.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const [command, ...args] = process.argv.slice(2);
const transport = new StdioClientTransport({ command, args, env: process.env });
let version = null;
transport.setProtocolVersion = (negotiated) => { version = negotiated; };
const client = new Client({ name: "ts-probe", version: "0.1.0" });
await client.connect(transport);
const { tools } = await client.listTools();
await client.close();
console.log(JSON.stringify({ version, tools: tools.map((t) => t.name) }));
