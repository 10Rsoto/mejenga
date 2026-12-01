-- ============================================================
-- Mejenga de los lunes · esquema de base de datos (Supabase)
-- Seguridad: cada tabla con RLS. El público solo LEE jugadores,
-- anotaciones y lo publicado; solo ESCRIBE a través de funciones
-- controladas (inscribirme, anotarme, no_voy) con validaciones y límites.
-- Categorías, teléfonos, llegadas y ajustes: solo administradores.
-- ============================================================


-- ---------- tablas ----------
create table if not exists public.jugadores (
  id        uuid primary key default gen_random_uuid(),
  nombre    text not null check (nombre ~ '^[A-Za-zÁÉÍÓÚÜÑáéíóúüñ''-]{1,30}$'),
  apellido  text not null check (apellido ~ '^[A-Za-zÁÉÍÓÚÜÑáéíóúüñ''-]{1,30}$'),
  apellido2 text not null default '' check (apellido2 ~ '^[A-Za-zÁÉÍÓÚÜÑáéíóúüñ''-]{0,30}$'),
  apodo     text not null default '' check (char_length(apodo) <= 30 and apodo !~ '[<>{}|\[\]]'),
  pos       text not null default '' check (pos in ('', 'alero', 'poste')),
  creado    timestamptz not null default now()
);

create table if not exists public.fichas (            -- privado: solo administradores
  jugador_id uuid primary key references public.jugadores(id) on delete cascade,
  cat        text not null default 'B' check (cat in ('A', 'B', 'C')),
  tel        text not null default '' check (tel ~ '^[0-9]{0,15}$')
);

create table if not exists public.anotaciones (
  id         bigint generated always as identity primary key,
  fecha      date not null,
  jugador_id uuid not null references public.jugadores(id) on delete cascade,
  orden      double precision not null default extract(epoch from clock_timestamp()),
  creado     timestamptz not null default now(),
  unique (fecha, jugador_id)
);
create index if not exists anotaciones_fecha on public.anotaciones (fecha, orden);

create table if not exists public.movimientos (       -- bitácora: solo administradores
  id         bigint generated always as identity primary key,
  jugador_id uuid,
  accion     text not null,
  creado     timestamptz not null default now()
);

create table if not exists public.admins (
  email text primary key check (email = lower(email)),
  dueno boolean not null default false
);

create table if not exists public.ajustes (           -- solo administradores
  clave text primary key,
  valor jsonb not null default '{}'::jsonb
);

create table if not exists public.ajustes_dueno (     -- solo el dueño
  clave text primary key,
  valor jsonb not null default '{}'::jsonb
);

create table if not exists public.publicado (         -- lectura pública, escritura de administradores
  clave       text primary key,
  valor       jsonb not null default '{}'::jsonb,
  actualizado timestamptz not null default now()
);

-- ---------- quién es quién ----------
create or replace function public.es_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.admins a where a.email = lower(coalesce(auth.jwt() ->> 'email', '')));
$$;

create or replace function public.es_dueno() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.admins a where a.dueno and a.email = lower(coalesce(auth.jwt() ->> 'email', '')));
$$;

create or replace function public.proximo_lunes() returns date
language sql stable set search_path = public as $$
  select d + ((8 - extract(isodow from d)::int) % 7)
  from (select (now() at time zone 'America/Costa_Rica')::date as d) x;
$$;

-- ---------- permisos de tablas (mínimos) ----------
revoke all on all tables in schema public from anon, authenticated;
grant select on public.jugadores, public.anotaciones, public.publicado to anon, authenticated;
grant insert, update, delete on public.jugadores, public.anotaciones, public.publicado to authenticated;
grant select, insert, update, delete on public.fichas, public.ajustes, public.ajustes_dueno to authenticated;
grant select on public.movimientos, public.admins to authenticated;
grant insert, delete on public.admins to authenticated;

alter table public.jugadores     enable row level security;
alter table public.fichas        enable row level security;
alter table public.anotaciones   enable row level security;
alter table public.movimientos   enable row level security;
alter table public.admins        enable row level security;
alter table public.ajustes       enable row level security;
alter table public.ajustes_dueno enable row level security;
alter table public.publicado     enable row level security;

drop policy if exists leer on public.jugadores;
create policy leer on public.jugadores for select to anon, authenticated using (true);
drop policy if exists admin on public.jugadores;
create policy admin on public.jugadores for all to authenticated using (public.es_admin()) with check (public.es_admin());

drop policy if exists admin on public.fichas;
drop policy if exists dueno on public.fichas;
create policy dueno on public.fichas for all to authenticated using (public.es_dueno()) with check (public.es_dueno());

drop policy if exists leer on public.anotaciones;
create policy leer on public.anotaciones for select to anon, authenticated using (true);
drop policy if exists admin on public.anotaciones;
create policy admin on public.anotaciones for all to authenticated using (public.es_admin()) with check (public.es_admin());

drop policy if exists admin on public.movimientos;
create policy admin on public.movimientos for select to authenticated using (public.es_admin());

drop policy if exists admin on public.admins;
create policy admin on public.admins for select to authenticated using (public.es_admin());
drop policy if exists dueno_agrega on public.admins;
create policy dueno_agrega on public.admins for insert to authenticated with check (public.es_dueno() and not dueno);
drop policy if exists dueno_quita on public.admins;
create policy dueno_quita on public.admins for delete to authenticated using (public.es_dueno() and not dueno);

drop policy if exists admin on public.ajustes;
create policy admin on public.ajustes for all to authenticated using (public.es_admin()) with check (public.es_admin());

drop policy if exists dueno on public.ajustes_dueno;
create policy dueno on public.ajustes_dueno for all to authenticated using (public.es_dueno()) with check (public.es_dueno());

drop policy if exists leer on public.publicado;
create policy leer on public.publicado for select to anon, authenticated using (true);
drop policy if exists admin on public.publicado;
create policy admin on public.publicado for all to authenticated using (public.es_admin()) with check (public.es_admin());

-- ---------- funciones públicas controladas ----------
create or replace function public.sin_tildes(t text) returns text
language sql immutable set search_path = public as $$
  select translate(lower(btrim(coalesce(t, ''))), 'áéíóúüñàèìòù', 'aeiouunaeiou');
$$;

create or replace function public.inscribirme(p_nombre text, p_apellido text, p_apellido2 text, p_apodo text, p_pos text, p_tel text)
returns uuid language plpgsql security definer set search_path = public as $$
declare
  v_id uuid;
  v_n text := initcap(btrim(coalesce(p_nombre, '')));
  v_a text := initcap(btrim(coalesce(p_apellido, '')));
  v_a2 text := initcap(btrim(coalesce(p_apellido2, '')));
  v_ap text := btrim(regexp_replace(coalesce(p_apodo, ''), '\s+', ' ', 'g'));
  v_tel text := regexp_replace(coalesce(p_tel, ''), '[^0-9]', '', 'g');
  v_pos text := lower(btrim(coalesce(p_pos, '')));
begin
  if v_n !~ '^[A-Za-zÁÉÍÓÚÜÑáéíóúüñ''-]{1,30}$' or v_a !~ '^[A-Za-zÁÉÍÓÚÜÑáéíóúüñ''-]{1,30}$' then raise exception 'NOMBRE' using errcode = 'P0001'; end if;
  if v_a2 <> '' and v_a2 !~ '^[A-Za-zÁÉÍÓÚÜÑáéíóúüñ''-]{1,30}$' then raise exception 'NOMBRE' using errcode = 'P0001'; end if;
  if char_length(v_ap) > 30 or v_ap ~ '[<>{}|\[\]]' then raise exception 'APODO' using errcode = 'P0001'; end if;
  if v_pos not in ('alero', 'poste') then raise exception 'POSICION' using errcode = 'P0001'; end if;
  if char_length(v_tel) < 8 or char_length(v_tel) > 15 then raise exception 'TELEFONO' using errcode = 'P0001'; end if;
  -- límites contra abuso
  if (select count(*) from jugadores where creado > now() - interval '1 hour') >= 25 then raise exception 'LIMITE' using errcode = 'P0001'; end if;
  if (select count(*) from jugadores) >= 300 then raise exception 'LIMITE' using errcode = 'P0001'; end if;
  -- mismo teléfono = misma persona
  if exists (select 1 from fichas f where right(f.tel, 8) = right(v_tel, 8)) then raise exception 'YA_INSCRITO' using errcode = 'P0001'; end if;
  -- nombres repetidos: hace falta segundo apellido o un apodo distinto
  if exists (select 1 from jugadores j where sin_tildes(j.nombre) = sin_tildes(v_n) and sin_tildes(j.apellido) = sin_tildes(v_a)) then
    if (v_a2 = '' or exists (select 1 from jugadores j where sin_tildes(j.nombre) = sin_tildes(v_n) and sin_tildes(j.apellido) = sin_tildes(v_a) and sin_tildes(j.apellido2) = sin_tildes(v_a2)))
       and (v_ap = '' or exists (select 1 from jugadores j where j.apodo <> '' and sin_tildes(j.apodo) = sin_tildes(v_ap))) then
      raise exception 'DUPLICADO' using errcode = 'P0001';
    end if;
  else
    v_a2 := '';
  end if;
  if v_ap <> '' and exists (select 1 from jugadores j where j.apodo <> '' and sin_tildes(j.apodo) = sin_tildes(v_ap)) then raise exception 'APODO_USADO' using errcode = 'P0001'; end if;
  insert into jugadores (nombre, apellido, apellido2, apodo, pos) values (v_n, v_a, v_a2, v_ap, v_pos) returning id into v_id;
  insert into fichas (jugador_id, tel) values (v_id, v_tel) on conflict (jugador_id) do update set tel = excluded.tel;
  insert into movimientos (jugador_id, accion) values (v_id, 'inscripcion');
  return v_id;
end $$;

create or replace function public.anotarme(p_jugador uuid) returns integer
language plpgsql security definer set search_path = public as $$
declare v_f date := proximo_lunes(); v_pos integer;
begin
  -- las anotaciones solo abren el lunes (hora de Costa Rica); los administradores pueden anotar a mano cualquier día
  if extract(isodow from (now() at time zone 'America/Costa_Rica')) <> 1 then raise exception 'SOLO_LUNES' using errcode = 'P0001'; end if;
  if not exists (select 1 from jugadores where id = p_jugador) then raise exception 'NO_EXISTE' using errcode = 'P0001'; end if;
  if (select count(*) from anotaciones where fecha = v_f) >= 40 then raise exception 'LLENO' using errcode = 'P0001'; end if;
  if (select count(*) from movimientos where jugador_id = p_jugador and creado > now() - interval '10 minutes') >= 6 then raise exception 'LIMITE' using errcode = 'P0001'; end if;
  insert into anotaciones (fecha, jugador_id) values (v_f, p_jugador) on conflict (fecha, jugador_id) do nothing;
  insert into movimientos (jugador_id, accion) values (p_jugador, 'anotado');
  select count(*) into v_pos from anotaciones a
   where a.fecha = v_f and a.orden <= (select orden from anotaciones where fecha = v_f and jugador_id = p_jugador);
  return v_pos;
end $$;

create or replace function public.no_voy(p_jugador uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if (select count(*) from movimientos where jugador_id = p_jugador and creado > now() - interval '10 minutes') >= 6 then raise exception 'LIMITE' using errcode = 'P0001'; end if;
  delete from anotaciones where fecha = proximo_lunes() and jugador_id = p_jugador;
  insert into movimientos (jugador_id, accion) values (p_jugador, 'no_voy');
end $$;

revoke all on function public.inscribirme(text, text, text, text, text, text), public.anotarme(uuid), public.no_voy(uuid),
  public.es_admin(), public.es_dueno(), public.proximo_lunes(), public.sin_tildes(text) from public;
grant execute on function public.inscribirme(text, text, text, text, text, text), public.anotarme(uuid), public.no_voy(uuid),
  public.proximo_lunes() to anon, authenticated;
grant execute on function public.es_admin(), public.es_dueno(), public.sin_tildes(text) to anon, authenticated;

-- ---------- toda ficha nueva nace con categoría B (los administradores no tocan fichas) ----------
create or replace function public.crear_ficha() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into fichas (jugador_id) values (new.id) on conflict (jugador_id) do nothing;
  return new;
end $$;
drop trigger if exists ficha_nueva on public.jugadores;
create trigger ficha_nueva after insert on public.jugadores for each row execute function public.crear_ficha();
revoke all on function public.crear_ficha() from public;

-- ---------- armado de equipos en el servidor ----------
-- Usa categorías, posiciones y reglas privadas sin enviarlas al navegador: devuelve solo los ids de cada equipo.
create or replace function public._costo(t int[], k int, pts int[], cat text[], grp text[], pa int[], pb int[], ra int, rb0 int, rb1 int)
returns double precision language plpgsql immutable set search_path = public as $$
declare
  n int := coalesce(array_length(t, 1), 0);
  s int[] := array_fill(0, array[k]); na int[] := array_fill(0, array[k]); nb int[] := array_fill(0, array[k]);
  nc int[] := array_fill(0, array[k]); nf int[] := array_fill(0, array[k]); np int[] := array_fill(0, array[k]);
  c double precision := 0; m double precision := 0; i int; x int;
  mxa int; mna int; mxb int; mnb int; mxc int; mnc int;
begin
  for i in 1..n loop
    x := t[i]; s[x] := s[x] + pts[i];
    if cat[i] = 'A' then na[x] := na[x] + 1; elsif cat[i] = 'B' then nb[x] := nb[x] + 1; else nc[x] := nc[x] + 1; end if;
    if grp[i] = 'F' then nf[x] := nf[x] + 1; elsif grp[i] = 'C' then np[x] := np[x] + 1; end if;
  end loop;
  for x in 1..k loop m := m + s[x]; end loop;
  m := m / k;
  mxa := na[1]; mna := na[1]; mxb := nb[1]; mnb := nb[1]; mxc := nc[1]; mnc := nc[1];
  for x in 1..k loop
    c := c + (s[x] - m) * (s[x] - m) * 6
           + greatest(0, na[x] - ra) * 150
           + greatest(0, nb[x] - (case when na[x] > 0 then rb1 else rb0 end)) * 120
           + (nf[x] - np[x]) * (nf[x] - np[x]) * 1.5;
    mxa := greatest(mxa, na[x]); mna := least(mna, na[x]);
    mxb := greatest(mxb, nb[x]); mnb := least(mnb, nb[x]);
    mxc := greatest(mxc, nc[x]); mnc := least(mnc, nc[x]);
  end loop;
  c := c + (mxa - mna) * (mxa - mna) + (mxb - mnb) * (mxb - mnb) + (mxc - mnc) * (mxc - mnc);
  for i in 1..coalesce(array_length(pa, 1), 0) loop
    if t[pa[i]] = t[pb[i]] then c := c + 1000; end if;
  end loop;
  return c;
end $$;

create or replace function public.armar_equipos(p_ids uuid[], p_k int) returns jsonb
language plpgsql volatile security definer set search_path = public as $$
declare
  n int := coalesce(array_length(p_ids, 1), 0);
  pts int[] := '{}'; cat text[] := '{}'; grp text[] := '{}'; k1 text[] := '{}'; k2 text[] := '{}';
  pa int[] := '{}'; pb int[] := '{}';
  ra int := 1; rb0 int := 2; rb1 int := 2;
  v jsonb; regla jsonb; la text[]; lb text[];
  vpos text; vcat text; vk1 text; vk2 text;
  i int; j int; r int; it int; a int; b int; tmp int; tm int;
  cur double precision; nuevo double precision; best double precision;
  t int[]; bestt int[]; ord int[]; res jsonb;
begin
  if not es_admin() then raise exception 'NO_AUTORIZADO' using errcode = 'P0001'; end if;
  if n < 4 or n > 40 or p_k < 2 or p_k > 7 or p_k > n then raise exception 'DATOS' using errcode = 'P0001'; end if;
  if (select count(distinct x) from unnest(p_ids) x) <> n then raise exception 'DATOS' using errcode = 'P0001'; end if;
  select valor into v from ajustes_dueno where clave = 'reglas';
  if v is not null then
    ra := greatest(1, coalesce((v ->> 'a')::int, 1)); rb0 := coalesce((v ->> 'b0')::int, 2); rb1 := coalesce((v ->> 'b1')::int, 2);
  end if;
  for i in 1..n loop
    select j2.pos, coalesce(f.cat, 'B'), sin_tildes(split_part(j2.nombre, ' ', 1)) || ' ' || sin_tildes(j2.apellido), sin_tildes(j2.apodo)
      into vpos, vcat, vk1, vk2
      from jugadores j2 left join fichas f on f.jugador_id = j2.id where j2.id = p_ids[i];
    if not found then raise exception 'NO_EXISTE' using errcode = 'P0001'; end if;
    cat := cat || vcat;
    pts := pts || (case vcat when 'A' then 3 when 'C' then 1 else 2 end);
    grp := grp || (case vpos when 'alero' then 'F' when 'poste' then 'C' else 'U' end);
    k1 := k1 || vk1; k2 := k2 || coalesce(vk2, '');
  end loop;
  select valor into v from ajustes_dueno where clave = 'sep';
  if v is not null then
    for regla in select value from jsonb_array_elements(coalesce(v -> 'sep', '[]'::jsonb)) loop
      select coalesce(array_agg(sin_tildes(x)), '{}') into la from jsonb_array_elements_text(coalesce(regla -> 'a', '[]'::jsonb)) x;
      select coalesce(array_agg(sin_tildes(x)), '{}') into lb from jsonb_array_elements_text(coalesce(regla -> 'b', '[]'::jsonb)) x;
      for i in 1..n loop
        if k1[i] = any(la) or (k2[i] <> '' and k2[i] = any(la)) then
          for j in 1..n loop
            if j <> i and (k1[j] = any(lb) or (k2[j] <> '' and k2[j] = any(lb))) then pa := pa || i; pb := pb || j; end if;
          end loop;
        end if;
      end loop;
    end loop;
  end if;
  for r in 1..8 loop
    select array_agg(x order by pts[x] desc, random()) into ord from generate_series(1, n) x;
    t := array_fill(0, array[n]);
    for i in 1..n loop
      tm := (i - 1) % p_k;
      if ((i - 1) / p_k) % 2 = 1 then tm := p_k - 1 - tm; end if;
      t[ord[i]] := tm + 1;
    end loop;
    cur := _costo(t, p_k, pts, cat, grp, pa, pb, ra, rb0, rb1);
    for it in 1..1500 loop
      a := 1 + floor(random() * n)::int; b := 1 + floor(random() * n)::int;
      continue when t[a] = t[b];
      tmp := t[a]; t[a] := t[b]; t[b] := tmp;
      nuevo := _costo(t, p_k, pts, cat, grp, pa, pb, ra, rb0, rb1);
      if nuevo <= cur then cur := nuevo; else tmp := t[a]; t[a] := t[b]; t[b] := tmp; end if;
    end loop;
    if best is null or cur < best or (cur = best and random() < 0.5) then best := cur; bestt := t; end if;
  end loop;
  -- equipos ordenados por llegada promedio: los que llegaron antes entran a jugar primero
  select jsonb_agg(ids order by prom) into res from (
    select jsonb_agg(to_jsonb(p_ids[x]) order by x) as ids, avg(x) as prom
    from generate_series(1, n) x group by bestt[x]
  ) q;
  return res;
end $$;

revoke all on function public._costo(int[], int, int[], text[], text[], int[], int[], int, int, int), public.armar_equipos(uuid[], int) from public, anon;
grant execute on function public.armar_equipos(uuid[], int) to authenticated;

-- ---------- el jugador edita sus datos (cualquier día), confirmando con su teléfono ----------
create or replace function public.editar_mis_datos(p_jugador uuid, p_tel text, p_apodo text, p_pos text, p_tel_nuevo text)
returns text language plpgsql security definer set search_path = public as $$
declare
  v_tel text := regexp_replace(coalesce(p_tel, ''), '[^0-9]', '', 'g');
  v_nuevo text := regexp_replace(coalesce(p_tel_nuevo, ''), '[^0-9]', '', 'g');
  v_ap text := btrim(regexp_replace(coalesce(p_apodo, ''), '\s+', ' ', 'g'));
  v_pos text := lower(btrim(coalesce(p_pos, '')));
  v_guardado text;
begin
  if (select count(*) from movimientos where jugador_id = p_jugador and creado > now() - interval '10 minutes') >= 6 then return 'LIMITE'; end if;
  select tel into v_guardado from fichas where jugador_id = p_jugador;
  if v_guardado is null then return 'NO_EXISTE'; end if;
  if char_length(v_tel) < 8 or char_length(v_guardado) < 8 or right(v_tel, 8) <> right(v_guardado, 8) then
    insert into movimientos (jugador_id, accion) values (p_jugador, 'edicion_rechazada');   -- cuenta para el límite de intentos
    return 'TELEFONO_NO_COINCIDE';
  end if;
  if char_length(v_ap) > 30 or v_ap ~ '[<>{}|\[\]]' then return 'APODO'; end if;
  if v_ap <> '' and exists (select 1 from jugadores j where j.id <> p_jugador and j.apodo <> '' and sin_tildes(j.apodo) = sin_tildes(v_ap)) then return 'APODO_USADO'; end if;
  if v_pos not in ('alero', 'poste') then return 'POSICION'; end if;
  if v_nuevo <> '' then
    if char_length(v_nuevo) < 8 or char_length(v_nuevo) > 15 then return 'TELEFONO'; end if;
    if exists (select 1 from fichas f where f.jugador_id <> p_jugador and right(f.tel, 8) = right(v_nuevo, 8)) then return 'YA_INSCRITO'; end if;
    update fichas set tel = v_nuevo where jugador_id = p_jugador;
  end if;
  update jugadores set apodo = v_ap, pos = v_pos where id = p_jugador;
  insert into movimientos (jugador_id, accion) values (p_jugador, 'edicion');
  return 'OK';
end $$;
revoke all on function public.editar_mis_datos(uuid, text, text, text, text) from public;
grant execute on function public.editar_mis_datos(uuid, text, text, text, text) to anon, authenticated;
