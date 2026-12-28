import { getOAuthConnections } from "@/app/(prowler)/oauth/_actions";

import { ConnectedAppsList } from "./connected-apps-list";

export const ConnectedAppsCard = async () => (
  <ConnectedAppsList connections={await getOAuthConnections()} />
);
