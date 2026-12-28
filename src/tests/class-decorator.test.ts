import { expect } from "chai";
import { Authentication } from "..";

class Guarded {}

const WITHOUT_PROTOTYPE = Guarded.bind(null);

describe("method and accessor targets", () => {
  it("refuses a method, which would otherwise run without a token", () => {
    expect(() => {
      class MethodTarget {
        @Authentication()
        handler(): void {}
      }
      return MethodTarget;
    }).to.throw(TypeError, "does not apply to a method or an accessor");
  });

  it("refuses an accessor", () => {
    expect(() => {
      class AccessorTarget {
        @Authentication()
        get value(): number {
          return 1;
        }
      }
      return AccessorTarget;
    }).to.throw(TypeError, "does not apply to a method or an accessor");
  });
});

describe("class decorator target", () => {
  it("refuses a class that has no prototype object", () => {
    expect(() => {
      Authentication()(WITHOUT_PROTOTYPE);
    }).to.throw(TypeError, "A class decorator applies to a class.");
  });

  it("accepts a class with a prototype object", () => {
    expect(() => {
      Authentication()(Guarded);
    }).not.to.throw();
  });
});
