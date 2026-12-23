import { type Handler, Message, State } from "@kronik/sdk";
import billing from "../src/actor.ts";

export default {
  ...billing,
  handle(input) {
    if (input.tag !== "message" || input.val.msg.name !== "seed-draft") return billing.handle(input);
    const draft = new Message(input.val.msg).json<{ id: string }>();
    new State().setJson(`invoice/${draft.id}`, draft);
    return { tag: "none" };
  },
} satisfies Handler;
