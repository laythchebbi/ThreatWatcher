// MSP console additions to Express's Request (middleware/msp.js).
declare global {
  namespace Express {
    interface Request {
      /** The signed-in person. Equals `user` unless they are inside a client workspace. */
      actor?: Request["user"];
      /** Their MSP membership, organisation and the client they are inside, or null. */
      msp?: {
        org: {
          _id: unknown;
          name: string;
          branding?: Record<string, unknown>;
          [key: string]: unknown;
        };
        membership: {
          _id: unknown;
          orgId: unknown;
          userId: unknown;
          role: string;
          allClients?: boolean;
          clientIds?: unknown[];
          [key: string]: unknown;
        };
        client: Request["user"] | null;
      } | null;
    }
  }
}

export {};
