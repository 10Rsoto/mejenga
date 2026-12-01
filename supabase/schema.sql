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
create policy admin on public.fichas for all to authenticated using (public.es_admin()) with check (public.es_admin());

drop policy if exists leer on public.anotaciones;
create policy leer on public.anotaciones for select to anon, authenticated using (true);
drop policy if exists admin on public.anotaciones;
create policy admin on public.anotaciones for all to authenticated using (public.es_admin()) with check (public.es_admin());

drop policy if exists admin on public.movimientos;
create policy admin on public.movimientos for select to authenticated using (public.es_admin());

drop policy if exists admin on public.admins;
create policy admin on public.admins for select to authenticated using (public.es_admin());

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
  insert into fichas (jugador_id, tel) values (v_id, v_tel);
  insert into movimientos (jugador_id, accion) values (v_id, 'inscripcion');
  return v_id;
end $$;

create or replace function public.anotarme(p_jugador uuid) returns integer
language plpgsql security definer set search_path = public as $$
declare v_f date := proximo_lunes(); v_pos integer;
begin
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
