import { connect } from "@vercel/connect/eve";
import { defineMcpClientConnection } from "eve/connections";

export default defineMcpClientConnection({
  url: "https://scio-prod-be.glean.com/mcp/default",
  description: "MCP server at scio-prod-be.glean.com.",
  auth: connect("scio-prod-be.glean.com/naveen"),
});
