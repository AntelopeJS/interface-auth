import { expect } from "chai";
import {
  type ComputedParameter,
  Controller,
  type ControllerClass,
  Get,
  getRegisteredRouteHandlers,
  Parameter,
  Post,
  type RouteHandler,
} from "@antelopejs/interface-api";
import { MakeMethodDecorator } from "@antelopejs/interface-core/decorators";
import {
  type AuthClaims,
  Authentication,
  CreateAuthDecorator,
  GetPublicRoute,
  IsAuthProvider,
  PublicRoute,
} from "..";

const Wrapped = MakeMethodDecorator((target, key, descriptor) => {
  Object.defineProperty(target, key, {
    ...descriptor,
    value: () => "wrapped",
  });
});

class ShopController extends Controller("/public-route/shop") {
  @Get("catalog")
  @PublicRoute("the storefront lists it signed out")
  catalog() {
    return [];
  }

  @PublicRoute("signed by the payment provider")
  @Post("webhook")
  webhook() {
    return {};
  }

  @Wrapped()
  @Get("banner")
  @PublicRoute("shown before sign-in")
  banner() {
    return {};
  }

  @Get("orders")
  orders(
    @Authentication() _user: AuthClaims,
    @Parameter("page") _page: string,
  ) {
    return [];
  }
}

@PublicRoute("load balancer checks")
class HealthController extends Controller("/public-route/health") {
  @Get("live")
  live() {
    return {};
  }

  @Get("ready")
  @PublicRoute("probed by the deploy")
  ready() {
    return {};
  }
}

class HealthDetailsController extends HealthController.extend("details") {
  @Get("disk")
  disk() {
    return {};
  }
}

function routeOf(controller: ControllerClass, name: string): RouteHandler {
  const route = getRegisteredRouteHandlers().find(
    ({ handler }) =>
      handler.controller === controller && handler.location.endsWith(name),
  );
  if (!route) throw new Error(`No route ${name}`);
  return route.handler;
}

describe("@PublicRoute", () => {
  it("reads back from the route it marks, and from no other route of the controller", () => {
    expect(GetPublicRoute(routeOf(ShopController, "catalog"))).to.deep.equal({
      reason: "the storefront lists it signed out",
    });
    expect(GetPublicRoute(routeOf(ShopController, "orders"))).to.equal(
      undefined,
    );
  });

  it("reads back whatever its order among the method's decorators", () => {
    expect(GetPublicRoute(routeOf(ShopController, "webhook"))).to.deep.equal({
      reason: "signed by the payment provider",
    });
    expect(GetPublicRoute(routeOf(ShopController, "banner"))).to.deep.equal({
      reason: "shown before sign-in",
    });
  });

  it("covers every route of a marked controller, a route's own reason first", () => {
    expect(GetPublicRoute(routeOf(HealthController, "live"))).to.deep.equal({
      reason: "load balancer checks",
    });
    expect(GetPublicRoute(routeOf(HealthController, "ready"))).to.deep.equal({
      reason: "probed by the deploy",
    });
  });

  it("does not open the routes of a controller that extends a marked one", () => {
    expect(GetPublicRoute(routeOf(HealthDetailsController, "disk"))).to.equal(
      undefined,
    );
  });
});

describe("IsAuthProvider", () => {
  it("tells the provider of an auth decorator from any other provider", () => {
    const [user, page] = routeOf(ShopController, "orders").parameters;

    expect(IsAuthProvider(user?.provider)).to.equal(true);
    expect(IsAuthProvider(page?.provider)).to.equal(false);
  });

  it("knows the provider an auth decorator sets for a whole controller", () => {
    const ApiKey = CreateAuthDecorator({ authenticator: () => "key" });
    @ApiKey()
    class KeyedController extends Controller("/public-route/keyed") {
      @Get("report")
      report() {
        return {};
      }
    }

    const properties: Record<PropertyKey, ComputedParameter> = routeOf(
      KeyedController,
      "report",
    ).properties;
    const providers = Object.getOwnPropertySymbols(properties).flatMap((key) =>
      Object.hasOwn(properties, key) ? properties[key].provider : [],
    );

    expect(providers.map(IsAuthProvider)).to.deep.equal([true]);
  });
});
