UPDATE rule AS old
SET spec = (
    SELECT json_set(
        json_remove(old.spec, '$.resource'),
        '$.bidirectional', json('false'),
        '$.target', json(CASE coalesce(service.spec ->> 'kind', 'device')
            WHEN 'device' THEN json_object(
                'kind', 'device',
                'device_id', service.spec ->> '$.executors[0]',
                'network', service.network,
                'name', service.name,
                'names', json(coalesce(service.spec -> 'names', '[]')),
                'mapped', service.spec ->> 'mapped'
            )
            ELSE json_object('kind', service.spec ->> 'kind', 'id', service.id)
        END)
    )
    FROM resource AS service
    WHERE service.tenant = old.tenant AND service.id = old.spec ->> 'resource'
)
WHERE json_type(old.spec, '$.resource') IS NOT NULL;

DELETE FROM resource WHERE coalesce(spec ->> 'kind', 'device') = 'device';
PRAGMA user_version = 9;
