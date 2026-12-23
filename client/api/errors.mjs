// The API's errors (no Node module: the browser uses them too).
export class ApiError extends Error {
  /** `status`: HTTP status; `code`: stable machine code (see docs/API.md, "Errors"). */
  constructor(status, code, message, details) {
    super(message);
    Object.assign(this, { status, code, details });
  }
}
export const bad = (message, details) => new ApiError(400, "invalid_request", message, details);
export const unauthorized = (message = "missing or invalid credentials") => new ApiError(401, "unauthorized", message);
export const forbidden = (message = "not allowed") => new ApiError(403, "forbidden", message);
export const notFound = (what = "resource") => new ApiError(404, "not_found", `${what} not found`);
export const conflict = (message) => new ApiError(409, "conflict", message);
