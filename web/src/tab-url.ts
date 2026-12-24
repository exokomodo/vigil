export function tabFromSearch(search: string): "mod" | "user" {
  const params = new URLSearchParams(search);
  return params.get("tab") === "user" || params.get("user_id") ? "user" : "mod";
}

export function recordTab(tab: string): void {
  if (tabFromSearch(window.location.search) !== tab) {
    window.history.pushState(null, "", `/?tab=${encodeURIComponent(tab)}`);
  }
}
