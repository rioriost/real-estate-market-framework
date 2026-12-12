-- =============================================================================
-- PKG_SPATIAL_VALUATION.sql
-- Legacy Oracle Spatial (SDO_GEOMETRY) Package Specification & Body (Source System)
-- Used as the baseline reference for Oracle Spatial -> Azure HorizonDB (PostGIS) migration.
-- =============================================================================

CREATE OR REPLACE PACKAGE PKG_SPATIAL_VALUATION AS
    PROCEDURE RUN_COMPARABLE_VALUATION(
        p_tenant_id     IN VARCHAR2,
        p_subject_id    IN VARCHAR2,
        p_radius_m      IN NUMBER,
        p_as_of_date    IN DATE,
        p_known_at_date IN DATE,
        p_ref_price_yen OUT NUMBER,
        p_status        OUT VARCHAR2
    );
END PKG_SPATIAL_VALUATION;
/

CREATE OR REPLACE PACKAGE BODY PKG_SPATIAL_VALUATION AS
    PROCEDURE RUN_COMPARABLE_VALUATION(
        p_tenant_id     IN VARCHAR2,
        p_subject_id    IN VARCHAR2,
        p_radius_m      IN NUMBER,
        p_as_of_date    IN DATE,
        p_known_at_date IN DATE,
        p_ref_price_yen OUT NUMBER,
        p_status        OUT VARCHAR2
    ) IS
        v_count NUMBER := 0;
        v_median_unit NUMBER := 0;
        v_area_m2 NUMBER := 150;
    BEGIN
        -- Legacy Oracle Spatial SDO_WITHIN_DISTANCE + MEDIAN query
        SELECT COUNT(*), MEDIAN( s.BASE_UNIT_PRICE_YEN * s.TIME_ADJ_FACTOR )
          INTO v_count, v_median_unit
          FROM LEGACY_SALE_RECORD s
          JOIN LEGACY_SITE_POINT subj
            ON subj.TENANT_ID = s.TENANT_ID
         WHERE s.TENANT_ID = p_tenant_id
           AND subj.SITE_ID = p_subject_id
           AND s.ZONE_CATEGORY = subj.ZONE_CATEGORY
           AND s.TX_END_DATE <= p_as_of_date
           AND s.PUBLISHED_AT <= p_known_at_date
           AND MDSYS.SDO_WITHIN_DISTANCE(
                 s.SHAPE,
                 subj.SHAPE,
                 'distance=' || TO_CHAR(p_radius_m) || ' unit=M'
               ) = 'TRUE';

        IF v_count < 3 THEN
            p_status := 'insufficient_evidence';
            p_ref_price_yen := 0;
        ELSE
            p_status := 'completed';
            p_ref_price_yen := ROUND(v_median_unit * v_area_m2);
        END IF;
    END RUN_COMPARABLE_VALUATION;
END PKG_SPATIAL_VALUATION;
/
