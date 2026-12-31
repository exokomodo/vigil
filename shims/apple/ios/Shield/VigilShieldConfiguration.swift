// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).

import ManagedSettings
import ManagedSettingsUI
import UIKit

/// The text on the screen that iOS shows over a blocked app or website.
///
/// It is told what is blocked, and neither keeps nor passes on any of it.
final class VigilShieldConfiguration: ShieldConfigurationDataSource {
    private var shield: ShieldConfiguration {
        ShieldConfiguration(
            title: ShieldConfiguration.Label(text: "Blocked by Vigil", color: .label),
            subtitle: ShieldConfiguration.Label(
                text: "Your ally's rules block this. To ask for it, talk to your ally.",
                color: .secondaryLabel
            ),
            // Without an extension that handles it, the button closes the app or the page.
            primaryButtonLabel: ShieldConfiguration.Label(text: "Close", color: .systemBackground),
            primaryButtonBackgroundColor: .label
        )
    }

    override func configuration(shielding application: Application) -> ShieldConfiguration {
        shield
    }

    override func configuration(
        shielding application: Application,
        in category: ActivityCategory
    ) -> ShieldConfiguration {
        shield
    }

    override func configuration(shielding webDomain: WebDomain) -> ShieldConfiguration {
        shield
    }

    override func configuration(
        shielding webDomain: WebDomain,
        in category: ActivityCategory
    ) -> ShieldConfiguration {
        shield
    }
}
