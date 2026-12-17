package eu.faircode.netguard;

import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class IABCommunityFeaturesTest {
    @Test
    public void requestedFeaturesAreEnabled() {
        String[] features = {
                ActivityPro.SKU_LOG,
                ActivityPro.SKU_FILTER,
                ActivityPro.SKU_NOTIFY,
                ActivityPro.SKU_SPEED,
                ActivityPro.SKU_THEME,
                ActivityPro.SKU_PRO1
        };

        for (String feature : features)
            assertTrue("Feature must be enabled: " + feature,
                    IAB.isCommunityFeature(feature));
    }

    @Test
    public void donationsAndSupportAreNotMarkedAsPurchased() {
        assertFalse(IAB.isCommunityFeature(ActivityPro.SKU_DONATION));
        assertFalse(IAB.isCommunityFeature(ActivityPro.SKU_SUPPORT1));
        assertFalse(IAB.isCommunityFeature(ActivityPro.SKU_SUPPORT2));
    }

    @Test
    public void unknownAndNullProductsAreNotEnabled() {
        assertFalse(IAB.isCommunityFeature("unknown"));
        assertFalse(IAB.isCommunityFeature(null));
    }
}
