import { getOAuthConnections } from "../_actions";

import { ConnectedAppsList } from "./connected-apps-list";

export const ConnectedAppsCard = async () => (
  <ConnectedAppsList connections={await getOAuthConnections()} />
);
