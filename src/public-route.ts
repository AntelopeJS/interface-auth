import type { RouteHandler } from "@antelopejs/interface-api";
import { GetMetadata } from "@antelopejs/interface-core";
import { MakeMethodAndClassDecorator } from "@antelopejs/interface-core/decorators";

/**
 * Why a route is public, as its {@link PublicRoute} marker says.
 */
export interface PublicRouteMark {
  readonly reason: string;
}

class PublicRouteMeta {
  static readonly key = Symbol("public-route");
  controller?: PublicRouteMark;
  readonly methods = new Map<PropertyKey, PublicRouteMark>();
}

/**
 * Says that a route answers callers who are not signed in on purpose, and why.
 * `ajs doctor` reports a route that no guard protects unless it carries this
 * marker. It changes nothing when a request arrives.
 *
 * On a method, it marks that route. On a controller class, it marks every
 * route the class declares, routes added later included, and none of a class
 * that extends it. A guard on a marked route still applies.
 *
 * @param reason - Why the route is public. `ajs doctor` reports an empty one
 *
 * @example
 * ```typescript
 * import { Controller, Post } from '@antelopejs/interface-api';
 * import { PublicRoute } from '@antelopejs/interface-auth';
 *
 * class StripeController extends Controller('/stripe') {
 *   @Post('webhook')
 *   @PublicRoute('Stripe calls it, and the handler checks its signature')
 *   receive() {
 *     return { received: true };
 *   }
 * }
 * ```
 */
export const PublicRoute = MakeMethodAndClassDecorator(
  (target, key, _descriptor, reason: string) => {
    if (key === undefined) {
      GetMetadata(target, PublicRouteMeta, false).controller = { reason };
      return;
    }
    GetMetadata(target.constructor, PublicRouteMeta, false).methods.set(key, {
      reason,
    });
  },
);

/**
 * Reads the {@link PublicRoute} marker of a registered route: the one on its
 * method, else the one on its controller class.
 *
 * @param route - A route handler, as `getRegisteredRouteHandlers` lists it
 * @returns The marker, or `undefined` when neither carries one
 */
export function GetPublicRoute(
  route: Pick<RouteHandler, "callback" | "controller">,
): PublicRouteMark | undefined {
  const marks = GetMetadata(route.controller, PublicRouteMeta, false);
  for (const [key, mark] of marks.methods) {
    const method = Object.getOwnPropertyDescriptor(
      route.controller.prototype,
      key,
    );
    if (
      method?.value === route.callback ||
      route.callback.name === String(key)
    ) {
      return mark;
    }
  }
  return marks.controller;
}
