export async function onRequest(context) {
  // The service binding is named "openauthority-api"; a hyphenated name needs bracket access.
  return context.env["openauthority-api"].fetch(context.request);
}
