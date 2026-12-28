// Says what happened to the way a moderator signs in, to the people who rely on that moderator.

export interface ModeratorSignInChange {
  display_name: string;
  change_kind: string;
  changed_at: number;
}

const CHANGES: Record<string, { text: string; badge: string; label: string }> = {
  password_changed: {
    text: "changed their password while signed in.",
    badge: "badge-info",
    label: "Password changed",
  },
  recovered_with_key: {
    text: "set a new password after proving that they have their signing key.",
    badge: "badge-warn",
    label: "Account recovered",
  },
  recovery_code_created: {
    text: "can get a new password with a code that whoever runs the server created.",
    badge: "badge-bad",
    label: "Recovery code created",
  },
  recovered_with_code: {
    text: "got a new password with a code from whoever runs the server.",
    badge: "badge-bad",
    label: "Account recovered with a code",
  },
};

export function describeSignInChange(kind: string): { text: string; badge: string; label: string } {
  return (
    (Object.hasOwn(CHANGES, kind) ? CHANGES[kind] : undefined) ?? {
      text: "had a change to their sign-in that this page does not know.",
      badge: "badge-bad",
      label: "Unknown change",
    }
  );
}
